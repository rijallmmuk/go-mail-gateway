package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	mail "github.com/wneessen/go-mail"

	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/mimeutil"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

type Provider struct {
	timeout       time.Duration
	allowInsecure bool
	forceIPv4     bool
}

func NewProvider(timeout time.Duration, allowInsecure bool, forceIPv4 ...bool) *Provider {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	v4 := true
	if len(forceIPv4) > 0 {
		v4 = forceIPv4[0]
	}
	return &Provider{
		timeout:       timeout,
		allowInsecure: allowInsecure,
		forceIPv4:     v4,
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

// Verify melakukan handshake SMTP nyata (TCP -> EHLO -> STARTTLS/SSL -> AUTH) hingga 2 percobaan
// untuk gangguan koneksi sementara, tetapi langsung berhenti pada galat auth/TLS agar tidak spam login.
func (p *Provider) Verify(ctx context.Context, account domain.Account) domain.VerifyResult {
	now := time.Now().UTC()
	client, err := p.newClient(account, minDuration(p.timeout, 8*time.Second))
	if err != nil {
		cat := classifyErrorCategory(0, "", err.Error())
		return domain.VerifyResult{OK: false, Category: cat, Error: err.Error(), CheckedAt: now}
	}

	var lastErr error
	var lastCat domain.ErrorCategory
	var lastCode int

	for attempt := 0; attempt < 2; attempt++ {
		dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		err := client.DialWithContext(dialCtx)
		cancel()

		if err == nil {
			_ = client.Close()
			return domain.VerifyResult{OK: true, CheckedAt: time.Now().UTC()}
		}

		_ = client.Close()
		lastErr = err
		res := classifySendError("", err)
		lastCat = res.Category
		lastCode = res.SMTPCode

		// Galat autentikasi (535/534) atau TLS tidak boleh dicoba ulang agar tidak memicu blokir akun.
		if lastCat == domain.ErrCatAuthFailed || lastCat == domain.ErrCatTLSError {
			break
		}
		if attempt == 0 {
			select {
			case <-ctx.Done():
				break
			case <-time.After(350 * time.Millisecond):
			}
		}
	}

	return domain.VerifyResult{
		OK:        false,
		Category:  lastCat,
		SMTPCode:  lastCode,
		Error:     lastErr.Error(),
		CheckedAt: time.Now().UTC(),
	}
}

func (p *Provider) Send(ctx context.Context, account domain.Account, msg domain.Message) (domain.SubmissionResult, error) {
	client, err := p.newClient(account, p.timeout)
	if err != nil {
		return domain.SubmissionResult{
			Status:    domain.StatusSMTPRejected,
			Category:  classifyErrorCategory(0, "", err.Error()),
			Temporary: false,
			Detail:    err.Error(),
		}, err
	}
	defer func() { _ = client.Close() }()

	m, err := mimeutil.BuildMailMsg(account, msg)
	if err != nil {
		return domain.SubmissionResult{Status: domain.StatusSMTPRejected, Temporary: false, Detail: err.Error()}, err
	}

	// Tahap 1: Dial & handshake (aman retry 1x khusus gangguan jaringan sebelum MAIL FROM/DATA).
	var dialErr error
	for attempt := 0; attempt < 2; attempt++ {
		dialErr = client.DialWithContext(ctx)
		if dialErr == nil {
			break
		}
		_ = client.Close()
		classified := classifySendError(m.GetMessageID(), dialErr)
		if classified.Category != domain.ErrCatConnectionError || attempt == 1 {
			return classified, dialErr
		}
		select {
		case <-ctx.Done():
			return classified, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}

	// Tahap 2: Kirim pesan (tidak pernah auto-retry di sini agar aman dari duplikasi saat putus setelah DATA).
	if err := client.Send(m); err != nil {
		return classifySendError(m.GetMessageID(), err), err
	}

	return domain.SubmissionResult{
		ProviderMessageID: m.GetMessageID(),
		Status:            domain.StatusSMTPAccepted,
		AcceptedAt:        time.Now().UTC(),
		SMTPCode:          250,
	}, nil
}

func (p *Provider) newClient(account domain.Account, timeout time.Duration) (*mail.Client, error) {
	if account.TLSMode == domain.TLSModeNone && !p.allowInsecure {
		return nil, domain.ErrInsecureForbidden
	}

	opts := []mail.Option{
		mail.WithPort(account.SMTPPort),
		mail.WithTimeout(timeout),
	}

	if p.forceIPv4 {
		dialer := &net.Dialer{Timeout: minDuration(timeout, 8*time.Second)}
		opts = append(opts, mail.WithDialContextFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			if strings.HasPrefix(network, "tcp") {
				conn, err := dialer.DialContext(ctx, "tcp4", address)
				if err == nil {
					return conn, nil
				}
				// Fallback ke dual-stack hanya bila target memang literal IPv6 atau tidak punya A record.
				if strings.Contains(address, "[") {
					return dialer.DialContext(ctx, network, address)
				}
				return nil, err
			}
			return dialer.DialContext(ctx, network, address)
		}))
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
		return nil, fmt.Errorf("%w: unsupported tls_mode %q", domain.ErrValidation, account.TLSMode)
	}

	if account.AuthMode != domain.AuthModeNone && (account.SMTPUsername != "" || account.Secret != "") {
		opts = append(opts,
			mail.WithUsername(account.SMTPUsername),
			mail.WithPassword(account.Secret),
		)
		authType, err := resolveAuthType(account.AuthMode, account.TLSMode == domain.TLSModeNone)
		if err != nil {
			return nil, err
		}
		opts = append(opts, mail.WithSMTPAuth(authType))
	}

	client, err := mail.NewClient(account.SMTPHost, opts...)
	if err != nil {
		return nil, fmt.Errorf("create smtp client: %w", err)
	}
	return client, nil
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

		if (sendErr.Reason == mail.ErrSMTPDataClose || sendErr.Reason == mail.ErrWriteContent) && sendErr.ErrorCode() == 0 {
			res.Status = domain.StatusSubmissionUnknown
			res.Category = domain.ErrCatSubmissionUnknown
			res.Temporary = true
			return res
		}

		res.Category = classifyErrorCategory(res.SMTPCode, res.EnhancedCode, err.Error())
		if res.SMTPCode >= 500 || res.Category == domain.ErrCatAuthFailed || res.Category == domain.ErrCatPermanentRecipient {
			res.Temporary = false
		}
		return res
	}

	res.Category = classifyErrorCategory(0, "", err.Error())
	if res.Category == domain.ErrCatAuthFailed || res.Category == domain.ErrCatTLSError {
		res.Temporary = false
	}
	return res
}

func classifyErrorCategory(code int, enhanced, msg string) domain.ErrorCategory {
	lower := strings.ToLower(msg)
	enh := strings.ToLower(enhanced)

	switch {
	case code == 535 || code == 534 || strings.Contains(lower, "535 ") || strings.Contains(lower, "5.7.8") ||
		strings.Contains(lower, "username and password not accepted") || strings.Contains(lower, "badcredentials") ||
		strings.Contains(lower, "authentication failed") || strings.Contains(lower, "invalid login"):
		return domain.ErrCatAuthFailed
	case strings.Contains(enh, "5.4.5") || strings.Contains(lower, "5.4.5") || strings.Contains(lower, "daily user sending limit") ||
		strings.Contains(lower, "daily sending quota"):
		return domain.ErrCatQuotaExceeded
	case code == 421 || strings.Contains(lower, "421 ") || strings.Contains(lower, "4.7.0") || strings.Contains(lower, "try again later") ||
		strings.Contains(lower, "rate limit") || strings.Contains(lower, "too many"):
		return domain.ErrCatRateLimited
	case strings.HasPrefix(enh, "5.1.") || strings.Contains(lower, "5.1.1") || strings.Contains(lower, "user unknown") || strings.Contains(lower, "no such user"):
		return domain.ErrCatPermanentRecipient
	case strings.Contains(lower, "tls") || strings.Contains(lower, "x509") || strings.Contains(lower, "certificate") || strings.Contains(lower, "starttls"):
		return domain.ErrCatTLSError
	case strings.Contains(lower, "connection refused") || strings.Contains(lower, "i/o timeout") ||
		strings.Contains(lower, "no such host") || strings.Contains(lower, "network is unreachable") ||
		strings.Contains(lower, "dial tcp") || strings.Contains(lower, "eof"):
		return domain.ErrCatConnectionError
	default:
		return domain.ErrCatUnknown
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
