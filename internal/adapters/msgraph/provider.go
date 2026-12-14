package msgraph

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/mimeutil"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

const (
	defaultGraphBaseURL       = "https://graph.microsoft.com/v1.0"
	maxInlineAttachmentBytes  = 3 * 1024 * 1024 // Batas resmi Graph sendMail inline attachment (3 MB).
	defaultGraphTokenEndpoint = "https://login.microsoftonline.com/%s/oauth2/v2.0/token"
)

// SecretPayload adalah JSON OAuth2 terenkripsi di Account.Secret untuk provider ms_graph.
// Mendukung grant client_credentials (Mail.Send application permission) maupun refresh_token (delegated).
type SecretPayload struct {
	TenantID     string `json:"tenant_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	TokenURL     string `json:"token_url,omitempty"`
	APIBaseURL   string `json:"api_base_url,omitempty"`
	UseMePath    bool   `json:"use_me_path,omitempty"`
}

type cachedToken struct {
	accessToken string
	expiresAt   time.Time
}

// Provider mengirim email via Microsoft Graph API (/users/{from}/sendMail atau /me/sendMail) melalui HTTPS port 443.
type Provider struct {
	client *http.Client
	mu     sync.Mutex
	tokens map[string]cachedToken
}

func NewProvider(timeout time.Duration) *Provider {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &Provider{
		client: &http.Client{Timeout: timeout},
		tokens: make(map[string]cachedToken),
	}
}

func (p *Provider) Name() string {
	return string(domain.ProviderMSGraph)
}

func (p *Provider) Capabilities() domain.ProviderCapabilities {
	return domain.ProviderCapabilities{
		SupportsAttachments: true,
		SupportsDSN:         false,
		SupportsWebhooks:    false,
	}
}

func (p *Provider) Verify(ctx context.Context, account domain.Account) domain.VerifyResult {
	now := time.Now().UTC()
	var creds SecretPayload
	if err := json.Unmarshal([]byte(account.Secret), &creds); err != nil || creds.ClientID == "" || creds.ClientSecret == "" || (creds.TenantID == "" && creds.TokenURL == "") {
		return domain.VerifyResult{
			OK:        false,
			Category:  domain.ErrCatAuthFailed,
			Error:     "invalid or incomplete ms_graph oauth2 credentials",
			CheckedAt: now,
		}
	}
	if _, err := p.getAccessToken(ctx, account.ID, creds); err != nil {
		return domain.VerifyResult{
			OK:        false,
			Category:  domain.ErrCatAuthFailed,
			Error:     err.Error(),
			CheckedAt: time.Now().UTC(),
		}
	}
	return domain.VerifyResult{OK: true, CheckedAt: time.Now().UTC()}
}

func (p *Provider) Send(ctx context.Context, account domain.Account, msg domain.Message) (domain.SubmissionResult, error) {
	var creds SecretPayload
	if err := json.Unmarshal([]byte(account.Secret), &creds); err != nil {
		return domain.SubmissionResult{Status: domain.StatusSMTPRejected, Temporary: false, Detail: "invalid ms_graph secret json"},
			fmt.Errorf("%w: invalid ms_graph secret json", domain.ErrValidation)
	}
	if creds.ClientID == "" || creds.ClientSecret == "" || (creds.TenantID == "" && creds.TokenURL == "") {
		return domain.SubmissionResult{Status: domain.StatusSMTPRejected, Temporary: false, Detail: "incomplete ms_graph oauth2 credentials"},
			fmt.Errorf("%w: ms_graph requires tenant_id (or token_url), client_id, and client_secret", domain.ErrValidation)
	}

	payload, err := buildGraphPayload(msg)
	if err != nil {
		return domain.SubmissionResult{Status: domain.StatusSMTPRejected, Temporary: false, Detail: err.Error()}, err
	}

	accessToken, err := p.getAccessToken(ctx, account.ID, creds)
	if err != nil {
		return domain.SubmissionResult{Status: domain.StatusSMTPRejected, Temporary: true, Detail: err.Error()}, err
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return domain.SubmissionResult{}, err
	}

	baseURL := strings.TrimRight(creds.APIBaseURL, "/")
	if baseURL == "" {
		baseURL = defaultGraphBaseURL
	}
	endpoint := baseURL + "/users/" + url.PathEscape(account.FromAddress) + "/sendMail"
	if creds.UseMePath {
		endpoint = baseURL + "/me/sendMail"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return domain.SubmissionResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return domain.SubmissionResult{
			ProviderMessageID: msg.MessageID,
			Status:            domain.StatusSubmissionUnknown,
			Temporary:         true,
			Detail:            err.Error(),
		}, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))

	if resp.StatusCode == http.StatusAccepted || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		reqID := strings.TrimSpace(resp.Header.Get("request-id"))
		if msg.MessageID != "" {
			reqID = mimeutil.FormatAngleBracket(msg.MessageID)
		}
		return domain.SubmissionResult{
			ProviderMessageID: reqID,
			Status:            domain.StatusProviderAccepted,
			AcceptedAt:        time.Now().UTC(),
			SMTPCode:          resp.StatusCode,
		}, nil
	}

	if resp.StatusCode == http.StatusUnauthorized {
		p.invalidateToken(account.ID)
	}

	temp := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 || resp.StatusCode == http.StatusUnauthorized
	errMsg := fmt.Sprintf("ms graph http %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	return domain.SubmissionResult{
		Status:    domain.StatusSMTPRejected,
		SMTPCode:  resp.StatusCode,
		Temporary: temp,
		Detail:    errMsg,
	}, fmt.Errorf("%s", errMsg)
}

func buildGraphPayload(msg domain.Message) (map[string]any, error) {
	bodyType := "Text"
	content := msg.TextBody
	if msg.HTMLBody != "" {
		bodyType = "HTML"
		content = msg.HTMLBody
	}

	toRecips := mapRecipients(msg.To)
	messageObj := map[string]any{
		"subject": msg.Subject,
		"body": map[string]string{
			"contentType": bodyType,
			"content":     content,
		},
		"toRecipients": toRecips,
	}
	if len(msg.Cc) > 0 {
		messageObj["ccRecipients"] = mapRecipients(msg.Cc)
	}
	if len(msg.Bcc) > 0 {
		messageObj["bccRecipients"] = mapRecipients(msg.Bcc)
	}
	if msg.ReplyTo != "" {
		addresses, err := mail.ParseAddressList(msg.ReplyTo)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid reply_to", domain.ErrValidation)
		}
		var replies []string
		for _, address := range addresses {
			replies = append(replies, address.Address)
		}
		messageObj["replyTo"] = mapRecipients(replies)
	}

	var headers []map[string]string
	for k, v := range msg.Headers {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(k)), "x-") {
			headers = append(headers, map[string]string{"name": strings.TrimSpace(k), "value": v})
		}
	}
	if msg.InReplyTo != "" {
		if clean := mimeutil.FormatAngleBracket(msg.InReplyTo); clean != "" {
			headers = append(headers, map[string]string{"name": "In-Reply-To", "value": clean})
		}
	}
	if len(msg.References) > 0 {
		refs := make([]string, 0, len(msg.References))
		for _, r := range msg.References {
			if clean := mimeutil.FormatAngleBracket(r); clean != "" {
				refs = append(refs, clean)
			}
		}
		if len(refs) > 0 {
			headers = append(headers, map[string]string{"name": "References", "value": strings.Join(refs, " ")})
		}
	}
	if len(headers) > 0 {
		messageObj["internetMessageHeaders"] = headers
	}

	if len(msg.Attachments) > 0 {
		atts := make([]map[string]any, 0, len(msg.Attachments))
		var total int
		for _, a := range msg.Attachments {
			total += len(a.Data)
			if total > maxInlineAttachmentBytes {
				return nil, fmt.Errorf("%w: ms_graph inline attachments exceed 3 MB limit", domain.ErrValidation)
			}
			ct := a.ContentType
			if ct == "" {
				ct = "application/octet-stream"
			}
			atts = append(atts, map[string]any{
				"@odata.type":  "#microsoft.graph.fileAttachment",
				"name":         a.Filename,
				"contentType":  ct,
				"contentBytes": base64.StdEncoding.EncodeToString(a.Data),
			})
		}
		messageObj["attachments"] = atts
	}

	return map[string]any{
		"message":         messageObj,
		"saveToSentItems": true,
	}, nil
}

func mapRecipients(addrs []string) []map[string]any {
	out := make([]map[string]any, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, map[string]any{
			"emailAddress": map[string]string{"address": strings.TrimSpace(a)},
		})
	}
	return out
}

func (p *Provider) getAccessToken(ctx context.Context, accountID string, creds SecretPayload) (string, error) {
	p.mu.Lock()
	if tok, ok := p.tokens[accountID]; ok && time.Now().UTC().Before(tok.expiresAt.Add(-60*time.Second)) {
		p.mu.Unlock()
		return tok.accessToken, nil
	}
	p.mu.Unlock()

	tokenURL := strings.TrimSpace(creds.TokenURL)
	if tokenURL == "" {
		tokenURL = fmt.Sprintf(defaultGraphTokenEndpoint, url.PathEscape(creds.TenantID))
	}

	scope := strings.TrimSpace(creds.Scope)
	if scope == "" {
		scope = "https://graph.microsoft.com/.default"
	}

	form := url.Values{
		"client_id":     {creds.ClientID},
		"client_secret": {creds.ClientSecret},
		"scope":         {scope},
	}
	if creds.RefreshToken != "" {
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", creds.RefreshToken)
	} else {
		form.Set("grant_type", "client_credentials")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("ms graph token request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ms graph token http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.AccessToken == "" {
		return "", fmt.Errorf("invalid ms graph token response")
	}
	if parsed.ExpiresIn <= 0 {
		parsed.ExpiresIn = 3600
	}

	p.mu.Lock()
	p.tokens[accountID] = cachedToken{
		accessToken: parsed.AccessToken,
		expiresAt:   time.Now().UTC().Add(time.Duration(parsed.ExpiresIn) * time.Second),
	}
	p.mu.Unlock()

	return parsed.AccessToken, nil
}

func (p *Provider) invalidateToken(accountID string) {
	p.mu.Lock()
	delete(p.tokens, accountID)
	p.mu.Unlock()
}
