package smtp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	mail "github.com/wneessen/go-mail"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

type Provider struct {
	timeout       time.Duration
	allowInsecure bool
}

func NewProvider(timeout time.Duration, allowInsecure bool) *Provider {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &Provider{
		timeout:       timeout,
		allowInsecure: allowInsecure,
	}
}

func (p *Provider) Name() string {
	return string(domain.ProviderSMTP)
}

func (p *Provider) Capabilities() domain.ProviderCapabilities {
	return domain.ProviderCapabilities{
		SupportsAttachments: true,
		SupportsDSN:         false,
		SupportsWebhooks:    false,
	}
}

func (p *Provider) Send(ctx context.Context, account domain.Account, msg domain.Message) (domain.SubmissionResult, error) {
	if account.TLSMode == domain.TLSModeNone && !p.allowInsecure {
		return domain.SubmissionResult{}, domain.ErrInsecureForbidden
	}

	opts := []mail.Option{
		mail.WithPort(account.SMTPPort),
		mail.WithTimeout(p.timeout),
	}

	switch account.TLSMode {
	case domain.TLSModeSSL:
		opts = append(opts,
			mail.WithSSL(),
			mail.WithTLSConfig(&tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: account.SMTPHost,
			}),
		)
	case domain.TLSModeStartTLS, "":
		opts = append(opts,
			mail.WithTLSPolicy(mail.TLSMandatory),
			mail.WithTLSConfig(&tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: account.SMTPHost,
			}),
		)
	case domain.TLSModeNone:
		opts = append(opts, mail.WithTLSPolicy(mail.NoTLS))
	default:
		return domain.SubmissionResult{}, fmt.Errorf("%w: unsupported tls_mode %q", domain.ErrValidation, account.TLSMode)
	}

	if account.AuthMode != domain.AuthModeNone && (account.SMTPUsername != "" || account.Secret != "") {
		opts = append(opts,
			mail.WithUsername(account.SMTPUsername),
			mail.WithPassword(account.Secret),
		)
		authType, err := resolveAuthType(account.AuthMode, account.TLSMode == domain.TLSModeNone)
		if err != nil {
			return domain.SubmissionResult{}, err
		}
		opts = append(opts, mail.WithSMTPAuth(authType))
	}

	client, err := mail.NewClient(account.SMTPHost, opts...)
	if err != nil {
		return domain.SubmissionResult{}, fmt.Errorf("create smtp client: %w", err)
	}
	defer func() { _ = client.Close() }()

	m, err := buildMailMsg(account, msg)
	if err != nil {
		return domain.SubmissionResult{}, err
	}

	err = client.DialAndSendWithContext(ctx, m)
	if err == nil {
		return domain.SubmissionResult{
			ProviderMessageID: m.GetMessageID(),
			Status:            domain.StatusSMTPAccepted,
			AcceptedAt:        time.Now().UTC(),
			SMTPCode:          250,
		}, nil
	}

	return classifySendError(m.GetMessageID(), err), err
}

func resolveAuthType(mode domain.AuthMode, noTLS bool) (mail.SMTPAuthType, error) {
	switch mode {
	case domain.AuthModeAuto, "":
		if noTLS {
			return mail.SMTPAuthPlainNoEnc, nil
		}
		return mail.SMTPAuthAutoDiscover, nil
	case domain.AuthModePlain:
		if noTLS {
			return mail.SMTPAuthPlainNoEnc, nil
		}
		return mail.SMTPAuthPlain, nil
	case domain.AuthModeLogin:
		if noTLS {
			return mail.SMTPAuthLoginNoEnc, nil
		}
		return mail.SMTPAuthLogin, nil
	case domain.AuthModeXOAuth2:
		return mail.SMTPAuthXOAUTH2, nil
	default:
		return "", fmt.Errorf("%w: unsupported auth_mode %q", domain.ErrValidation, mode)
	}
}

func buildMailMsg(account domain.Account, msg domain.Message) (*mail.Msg, error) {
	m := mail.NewMsg()

	fromAddr := account.FromAddress
	if msg.From != "" {
		fromAddr = msg.From
	}
	fromName := account.FromName
	if msg.FromName != "" {
		fromName = msg.FromName
	}

	if fromName != "" {
		if err := m.FromFormat(fromName, fromAddr); err != nil {
			return nil, fmt.Errorf("%w: invalid from address: %v", domain.ErrValidation, err)
		}
	} else {
		if err := m.From(fromAddr); err != nil {
			return nil, fmt.Errorf("%w: invalid from address: %v", domain.ErrValidation, err)
		}
	}

	if err := m.To(msg.To...); err != nil {
		return nil, fmt.Errorf("%w: invalid to address: %v", domain.ErrValidation, err)
	}
	if len(msg.Cc) > 0 {
		if err := m.Cc(msg.Cc...); err != nil {
			return nil, fmt.Errorf("%w: invalid cc address: %v", domain.ErrValidation, err)
		}
	}
	if len(msg.Bcc) > 0 {
		if err := m.Bcc(msg.Bcc...); err != nil {
			return nil, fmt.Errorf("%w: invalid bcc address: %v", domain.ErrValidation, err)
		}
	}
	if msg.ReplyTo != "" {
		if err := m.ReplyTo(msg.ReplyTo); err != nil {
			return nil, fmt.Errorf("%w: invalid reply_to address: %v", domain.ErrValidation, err)
		}
	}

	m.Subject(msg.Subject)

	if msg.MessageID != "" {
		cleanID := strings.Trim(strings.TrimSpace(msg.MessageID), "<>")
		m.SetMessageIDWithValue(cleanID)
	} else {
		m.SetMessageID()
	}

	if msg.InReplyTo != "" {
		m.SetGenHeader(mail.HeaderInReplyTo, formatAngleBracket(msg.InReplyTo))
	}
	if len(msg.References) > 0 {
		refs := make([]string, 0, len(msg.References))
		for _, r := range msg.References {
			if clean := formatAngleBracket(r); clean != "" {
				refs = append(refs, clean)
			}
		}
		if len(refs) > 0 {
			m.SetGenHeader(mail.HeaderReferences, strings.Join(refs, " "))
		}
	}

	for k, v := range msg.Headers {
		key := strings.TrimSpace(k)
		if !strings.HasPrefix(strings.ToLower(key), "x-") {
			continue
		}
		if strings.ContainsAny(key+v, "\r\n") {
			return nil, fmt.Errorf("%w: invalid newline in custom header %q", domain.ErrValidation, key)
		}
		m.SetGenHeader(mail.Header(key), v)
	}

	switch {
	case msg.TextBody != "" && msg.HTMLBody != "":
		m.SetBodyString(mail.TypeTextPlain, msg.TextBody)
		m.AddAlternativeString(mail.TypeTextHTML, msg.HTMLBody)
	case msg.HTMLBody != "":
		m.SetBodyString(mail.TypeTextHTML, msg.HTMLBody)
	default:
		m.SetBodyString(mail.TypeTextPlain, msg.TextBody)
	}

	for _, att := range msg.Attachments {
		var fileOpts []mail.FileOption
		if att.ContentType != "" {
			fileOpts = append(fileOpts, mail.WithFileContentType(mail.ContentType(att.ContentType)))
		}
		m.AttachReadSeeker(att.Filename, bytes.NewReader(att.Data), fileOpts...)
	}

	return m, nil
}

func formatAngleBracket(raw string) string {
	clean := strings.TrimSpace(strings.Trim(strings.TrimSpace(raw), "<>"))
	if clean == "" || strings.ContainsAny(clean, "\r\n ") {
		return ""
	}
	return "<" + clean + ">"
}

func classifySendError(msgID string, err error) domain.SubmissionResult {
	res := domain.SubmissionResult{
		ProviderMessageID: msgID,
		Status:            domain.StatusSMTPRejected,
		Temporary:         true,
		Detail:            err.Error(),
	}

	var sendErr *mail.SendError
	if errors.As(err, &sendErr) {
		res.SMTPCode = sendErr.ErrorCode()
		res.EnhancedCode = sendErr.EnhancedStatusCode()
		res.Temporary = sendErr.IsTemp()

		// Koneksi terputus saat/setelah menulis payload DATA tanpa respons SMTP eksplisit:
		// status pengiriman ambigu (bisa jadi server sudah menerima pesan -> jangan auto-failover).
		if (sendErr.Reason == mail.ErrSMTPDataClose || sendErr.Reason == mail.ErrWriteContent) && sendErr.ErrorCode() == 0 {
			res.Status = domain.StatusSubmissionUnknown
			res.Temporary = true
			return res
		}

		if sendErr.ErrorCode() >= 500 {
			res.Status = domain.StatusSMTPRejected
			res.Temporary = false
			return res
		}
		if sendErr.ErrorCode() >= 400 {
			res.Status = domain.StatusSMTPRejected
			res.Temporary = true
			return res
		}
	}

	return res
}
