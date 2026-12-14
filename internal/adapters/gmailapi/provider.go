package gmailapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/mimeutil"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

const (
	defaultTokenURL   = "https://oauth2.googleapis.com/token"
	defaultAPIBaseURL = "https://gmail.googleapis.com"
)

// SecretPayload adalah struktur JSON yang disimpan terenkripsi di Account.Secret untuk provider gmail_api.
type SecretPayload struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
	TokenURL     string `json:"token_url,omitempty"`
	APIBaseURL   string `json:"api_base_url,omitempty"`
}

type cachedToken struct {
	accessToken string
	expiresAt   time.Time
}

// Provider mengirim email melalui Gmail REST API (port 443, scope minimal gmail.send)
// tanpa ketergantungan pada port SMTP 25/465/587.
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
	return string(domain.ProviderGmailAPI)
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
	if err := json.Unmarshal([]byte(account.Secret), &creds); err != nil || creds.ClientID == "" || creds.ClientSecret == "" || creds.RefreshToken == "" {
		return domain.VerifyResult{
			OK:        false,
			Category:  domain.ErrCatAuthFailed,
			Error:     "invalid or incomplete gmail_api oauth2 credentials",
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
		return domain.SubmissionResult{
			Status:    domain.StatusSMTPRejected,
			Temporary: false,
			Detail:    "invalid gmail_api oauth2 secret JSON",
		}, fmt.Errorf("%w: invalid gmail_api secret json", domain.ErrValidation)
	}
	if creds.ClientID == "" || creds.ClientSecret == "" || creds.RefreshToken == "" {
		return domain.SubmissionResult{
			Status:    domain.StatusSMTPRejected,
			Temporary: false,
			Detail:    "gmail_api secret requires client_id, client_secret, and refresh_token",
		}, fmt.Errorf("%w: incomplete gmail_api oauth2 credentials", domain.ErrValidation)
	}

	accessToken, err := p.getAccessToken(ctx, account.ID, creds)
	if err != nil {
		return domain.SubmissionResult{
			Status:    domain.StatusSMTPRejected,
			Temporary: true,
			Detail:    err.Error(),
		}, err
	}

	m, err := mimeutil.BuildMailMsg(account, msg)
	if err != nil {
		return domain.SubmissionResult{Status: domain.StatusSMTPRejected, Temporary: false, Detail: err.Error()}, err
	}

	var rawMIME bytes.Buffer
	if _, err := m.WriteTo(&rawMIME); err != nil {
		return domain.SubmissionResult{Status: domain.StatusSMTPRejected, Temporary: false, Detail: err.Error()}, err
	}

	encoded := base64.RawURLEncoding.EncodeToString(rawMIME.Bytes())
	bodyBytes, err := json.Marshal(map[string]string{"raw": encoded})
	if err != nil {
		return domain.SubmissionResult{}, err
	}

	baseURL := strings.TrimRight(creds.APIBaseURL, "/")
	if baseURL == "" {
		baseURL = defaultAPIBaseURL
	}
	endpoint := baseURL + "/gmail/v1/users/me/messages/send"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return domain.SubmissionResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		// Jika koneksi terputus saat/setelah request HTTPS dikirim, hasil pengiriman ambigu.
		return domain.SubmissionResult{
			ProviderMessageID: m.GetMessageID(),
			Status:            domain.StatusSubmissionUnknown,
			Temporary:         true,
			Detail:            err.Error(),
		}, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var okResp struct {
			ID       string `json:"id"`
			ThreadID string `json:"threadId"`
		}
		_ = json.Unmarshal(respBody, &okResp)
		providerID := m.GetMessageID()
		if okResp.ID != "" {
			providerID = okResp.ID
		}
		return domain.SubmissionResult{
			ProviderMessageID: providerID,
			Status:            domain.StatusProviderAccepted,
			AcceptedAt:        time.Now().UTC(),
			SMTPCode:          resp.StatusCode,
		}, nil
	}

	if resp.StatusCode == http.StatusUnauthorized {
		p.invalidateToken(account.ID)
	}

	temp := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 || resp.StatusCode == http.StatusUnauthorized
	errMsg := fmt.Sprintf("gmail api http %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	return domain.SubmissionResult{
		ProviderMessageID: m.GetMessageID(),
		Status:            domain.StatusSMTPRejected,
		SMTPCode:          resp.StatusCode,
		Temporary:         temp,
		Detail:            errMsg,
	}, fmt.Errorf("%s", errMsg)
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
		tokenURL = defaultTokenURL
	}

	form := url.Values{
		"client_id":     {creds.ClientID},
		"client_secret": {creds.ClientSecret},
		"refresh_token": {creds.RefreshToken},
		"grant_type":    {"refresh_token"},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("oauth2 token request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("oauth2 token refresh http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.AccessToken == "" {
		return "", fmt.Errorf("invalid oauth2 token response")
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
