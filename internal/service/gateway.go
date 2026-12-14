package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
	"github.com/rijallmmuk/go-mail-gateway/internal/ports"
)

type Limits struct {
	MaxAttachmentBytes       int64
	MaxTotalAttachmentsBytes int64
	MaxRecipientsPerMessage  int
	MaxRetryAttempts         int
	AllowInsecureSMTP        bool
}

type Gateway struct {
	store     ports.Store
	providers map[domain.ProviderType]ports.EmailProvider
	webhooks  *WebhookDispatcher
	limiter   *AccountRateLimiter
	limits    Limits
}

func NewGateway(store ports.Store, providers map[domain.ProviderType]ports.EmailProvider, webhooks *WebhookDispatcher, limits Limits) *Gateway {
	if limits.MaxAttachmentBytes <= 0 {
		limits.MaxAttachmentBytes = 10 * 1024 * 1024
	}
	if limits.MaxTotalAttachmentsBytes <= 0 {
		limits.MaxTotalAttachmentsBytes = 15 * 1024 * 1024
	}
	if limits.MaxRecipientsPerMessage <= 0 {
		limits.MaxRecipientsPerMessage = 50
	}
	if limits.MaxRetryAttempts <= 0 {
		limits.MaxRetryAttempts = 5
	}
	return &Gateway{
		store:     store,
		providers: providers,
		webhooks:  webhooks,
		limiter:   NewAccountRateLimiter(),
		limits:    limits,
	}
}

func (g *Gateway) UpsertAccount(ctx context.Context, acc domain.Account) (domain.Account, error) {
	acc.ID = strings.TrimSpace(acc.ID)
	acc.Name = strings.TrimSpace(acc.Name)
	acc.FromAddress = strings.ToLower(strings.TrimSpace(acc.FromAddress))
	acc.SMTPHost = strings.TrimSpace(acc.SMTPHost)

	if acc.ID == "" || acc.Name == "" || acc.FromAddress == "" {
		return domain.Account{}, fmt.Errorf("%w: id, name, and from_address are required", domain.ErrValidation)
	}
	if _, err := mail.ParseAddress(acc.FromAddress); err != nil {
		return domain.Account{}, fmt.Errorf("%w: invalid from_address", domain.ErrValidation)
	}
	if acc.Provider == "" {
		acc.Provider = domain.ProviderSMTP
	}
	if _, ok := g.providers[acc.Provider]; !ok {
		return domain.Account{}, fmt.Errorf("%w: unsupported provider %q", domain.ErrValidation, acc.Provider)
	}

	if acc.Provider == domain.ProviderSMTP {
		if acc.SMTPHost == "" {
			return domain.Account{}, fmt.Errorf("%w: smtp_host is required for smtp provider", domain.ErrValidation)
		}
		if acc.TLSMode == "" {
			acc.TLSMode = domain.TLSModeStartTLS
		}
		if acc.TLSMode == domain.TLSModeNone && !g.limits.AllowInsecureSMTP {
			return domain.Account{}, domain.ErrInsecureForbidden
		}
		if acc.AuthMode == "" {
			acc.AuthMode = domain.AuthModeAuto
		}
		if acc.SMTPPort <= 0 || acc.SMTPPort > 65535 {
			switch acc.TLSMode {
			case domain.TLSModeSSL:
				acc.SMTPPort = 465
			case domain.TLSModeStartTLS:
				acc.SMTPPort = 587
			default:
				acc.SMTPPort = 25
			}
		}
	} else {
		acc.TLSMode = ""
		acc.AuthMode = domain.AuthModeXOAuth2
	}
	if acc.DailyQuota <= 0 {
		acc.DailyQuota = 450
	}
	if acc.RateLimitPerMin <= 0 {
		acc.RateLimitPerMin = 20
	}

	if err := g.store.UpsertAccount(ctx, acc); err != nil {
		return domain.Account{}, err
	}
	saved, err := g.store.GetAccount(ctx, acc.ID)
	if err != nil {
		return domain.Account{}, err
	}
	saved.Secret = ""
	return saved, nil
}

// VerifyAccount melakukan handshake nyata (EHLO -> STARTTLS -> AUTH atau OAuth2 token) tanpa mengirim email.
// Jika id diisi dan secret kosong, memakai secret terenkripsi yang sudah tersimpan untuk id tersebut.
func (g *Gateway) VerifyAccount(ctx context.Context, acc domain.Account) (domain.VerifyResult, error) {
	acc.ID = strings.TrimSpace(acc.ID)
	acc.FromAddress = strings.ToLower(strings.TrimSpace(acc.FromAddress))
	acc.SMTPHost = strings.TrimSpace(acc.SMTPHost)

	if acc.ID != "" && acc.Secret == "" {
		if existing, err := g.store.GetAccount(ctx, acc.ID); err == nil {
			acc.Secret = existing.Secret
			if acc.Provider == "" {
				acc.Provider = existing.Provider
			}
			if acc.FromAddress == "" {
				acc.FromAddress = existing.FromAddress
			}
			if acc.SMTPHost == "" {
				acc.SMTPHost = existing.SMTPHost
			}
			if acc.SMTPPort == 0 {
				acc.SMTPPort = existing.SMTPPort
			}
			if acc.SMTPUsername == "" {
				acc.SMTPUsername = existing.SMTPUsername
			}
			if acc.TLSMode == "" {
				acc.TLSMode = existing.TLSMode
			}
			if acc.AuthMode == "" {
				acc.AuthMode = existing.AuthMode
			}
		}
	}

	if acc.Provider == "" {
		acc.Provider = domain.ProviderSMTP
	}
	provider, ok := g.providers[acc.Provider]
	if !ok {
		return domain.VerifyResult{}, fmt.Errorf("%w: unsupported provider %q", domain.ErrValidation, acc.Provider)
	}
	if acc.Provider == domain.ProviderSMTP {
		if acc.SMTPHost == "" {
			return domain.VerifyResult{}, fmt.Errorf("%w: smtp_host is required for smtp verification", domain.ErrValidation)
		}
		if acc.TLSMode == "" {
			acc.TLSMode = domain.TLSModeStartTLS
		}
		if acc.TLSMode == domain.TLSModeNone && !g.limits.AllowInsecureSMTP {
			return domain.VerifyResult{}, domain.ErrInsecureForbidden
		}
		if acc.AuthMode == "" {
			acc.AuthMode = domain.AuthModeAuto
		}
		if acc.SMTPPort <= 0 || acc.SMTPPort > 65535 {
			if acc.TLSMode == domain.TLSModeSSL {
				acc.SMTPPort = 465
			} else {
				acc.SMTPPort = 587
			}
		}
		if acc.SMTPUsername == "" && acc.FromAddress != "" {
			acc.SMTPUsername = acc.FromAddress
		}
	}

	return provider.Verify(ctx, acc), nil
}

// VerifyStoredAccount memverifikasi akun tersimpan dengan fitur anti-ban skip_if_sent_within.
func (g *Gateway) VerifyStoredAccount(ctx context.Context, id string, skipIfSentWithin time.Duration) (domain.VerifyResult, error) {
	acc, err := g.store.GetAccount(ctx, strings.TrimSpace(id))
	if err != nil {
		return domain.VerifyResult{}, err
	}
	if !acc.Active {
		return domain.VerifyResult{
			OK:        false,
			Category:  domain.ErrCatUnknown,
			Error:     "account is inactive",
			CheckedAt: time.Now().UTC(),
		}, nil
	}

	if skipIfSentWithin > 0 {
		stats, err := g.store.GetAccountStats(ctx, acc, time.Now().UTC().Add(-24*time.Hour))
		if err == nil && stats.LastAcceptedAt != nil && time.Since(*stats.LastAcceptedAt) <= skipIfSentWithin {
			return domain.VerifyResult{
				OK:        true,
				Skipped:   true,
				CheckedAt: time.Now().UTC(),
			}, nil
		}
	}

	provider, ok := g.providers[acc.Provider]
	if !ok {
		return domain.VerifyResult{}, fmt.Errorf("%w: provider %q not registered", domain.ErrValidation, acc.Provider)
	}
	return provider.Verify(ctx, acc), nil
}

func (g *Gateway) GetAccountStats(ctx context.Context, id string) (domain.AccountStats, error) {
	acc, err := g.store.GetAccount(ctx, strings.TrimSpace(id))
	if err != nil {
		return domain.AccountStats{}, err
	}
	return g.store.GetAccountStats(ctx, acc, time.Now().UTC().Add(-24*time.Hour))
}

type ProviderInfo struct {
	Name         string                      `json:"name"`
	Capabilities domain.ProviderCapabilities `json:"capabilities"`
}

func (g *Gateway) ProvidersInfo() []ProviderInfo {
	out := make([]ProviderInfo, 0, len(g.providers))
	for _, p := range g.providers {
		out = append(out, ProviderInfo{
			Name:         p.Name(),
			Capabilities: p.Capabilities(),
		})
	}
	return out
}

type SendResponse struct {
	Record     domain.MessageRecord `json:"message"`
	Replayed   bool                 `json:"replayed"`
	RetryAfter int                  `json:"retry_after_seconds,omitempty"`
}

func (g *Gateway) SendMessage(ctx context.Context, apiKey domain.APIKey, idempotencyKey string, msg domain.Message, async bool) (SendResponse, error) {
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	if idempotencyKey == "" || len(idempotencyKey) > 128 {
		return SendResponse{}, fmt.Errorf("%w: Idempotency-Key header is required (1-128 chars)", domain.ErrValidation)
	}

	if err := g.validateMessage(msg); err != nil {
		return SendResponse{}, err
	}

	if !apiKey.AllowsAccount(msg.AccountID) {
		return SendResponse{}, domain.ErrForbidden
	}

	account, err := g.store.GetAccount(ctx, msg.AccountID)
	if err != nil {
		return SendResponse{}, err
	}
	if !account.Active {
		return SendResponse{}, fmt.Errorf("%w: account %q is inactive", domain.ErrForbidden, account.ID)
	}

	// Tolak alamat From yang berbeda dengan akun pengirim agar tidak merusak SPF/DMARC.
	if msg.From != "" && !strings.EqualFold(strings.TrimSpace(msg.From), account.FromAddress) {
		return SendResponse{}, domain.ErrInvalidFrom
	}
	msg.From = account.FromAddress

	if _, ok := g.providers[account.Provider]; !ok {
		return SendResponse{}, fmt.Errorf("%w: provider %q not registered", domain.ErrValidation, account.Provider)
	}

	allRecipients := collectRecipients(msg)
	for _, rcpt := range allRecipients {
		if suppressed, sup, err := g.store.IsSuppressed(ctx, extractBareEmail(rcpt)); err != nil {
			return SendResponse{}, err
		} else if suppressed {
			return SendResponse{}, fmt.Errorf("%w: %s (%s)", domain.ErrSuppressed, sup.Email, sup.Reason)
		}
	}

	payloadHash := computePayloadHash(msg)
	initialStatus := domain.StatusProcessing
	var storedPayload *domain.Message
	var nextAttempt *time.Time
	attemptCount := 1

	if async {
		initialStatus = domain.StatusQueued
		storedPayload = &msg
		now := time.Now().UTC()
		nextAttempt = &now
		attemptCount = 0
	}

	rec := domain.MessageRecord{
		ID:             uuid.NewString(),
		APIKeyID:       apiKey.ID,
		AccountID:      account.ID,
		IdempotencyKey: idempotencyKey,
		PayloadHash:    payloadHash,
		FromAddress:    account.FromAddress,
		Recipients:     allRecipients,
		Subject:        msg.Subject,
		Status:         initialStatus,
		AttemptCount:   attemptCount,
		MaxAttempts:    g.limits.MaxRetryAttempts,
		NextAttemptAt:  nextAttempt,
	}

	existing, created, err := g.store.ReserveMessage(ctx, rec, storedPayload)
	if err != nil {
		return SendResponse{}, err
	}
	if !created {
		return SendResponse{Record: existing, Replayed: true}, nil
	}

	if async {
		g.emitWebhook(ctx, "message.queued", existing)
		return SendResponse{Record: existing, Replayed: false}, nil
	}

	// Mode sinkron: langsung eksekusi sekali tanpa background retry.
	updated, retryAfter, err := g.executeDirectSubmission(ctx, account, existing, msg)
	if err != nil {
		return SendResponse{Record: updated, RetryAfter: retryAfter}, err
	}
	return SendResponse{Record: updated, Replayed: false}, nil
}

func (g *Gateway) executeDirectSubmission(ctx context.Context, account domain.Account, rec domain.MessageRecord, msg domain.Message) (domain.MessageRecord, int, error) {
	startOfDay := time.Now().UTC().Truncate(24 * time.Hour)
	sentToday, err := g.store.CountAccountSentSince(ctx, account.ID, startOfDay)
	if err != nil {
		_ = g.store.UpdateMessageResult(ctx, rec.ID, domain.StatusSMTPRejected, "", 0, "quota check failed")
		return rec, 0, err
	}
	if sentToday > account.DailyQuota {
		_ = g.store.UpdateMessageResult(ctx, rec.ID, domain.StatusSMTPRejected, "", 0, domain.ErrQuotaExceeded.Error())
		return rec, 0, domain.ErrQuotaExceeded
	}

	if allowed, retryAfter := g.limiter.Allow(account.ID, account.RateLimitPerMin); !allowed {
		_ = g.store.UpdateMessageResult(ctx, rec.ID, domain.StatusSMTPRejected, "", 0, domain.ErrRateLimited.Error())
		return rec, int(retryAfter.Seconds()), domain.ErrRateLimited
	}

	provider := g.providers[account.Provider]
	res, sendErr := provider.Send(ctx, account, msg)
	errText := ""
	if sendErr != nil {
		errText = sendErr.Error()
		if res.Status == "" {
			res.Status = domain.StatusSMTPRejected
		}
	}

	if err := g.store.UpdateMessageResult(ctx, rec.ID, res.Status, res.ProviderMessageID, res.SMTPCode, errText); err != nil {
		return rec, 0, err
	}

	if res.Status == domain.StatusSMTPRejected && !res.Temporary {
		g.maybeSuppressHardBounce(ctx, rec.ID, rec.Recipients, res.SMTPCode, errText)
	}

	updated, err := g.store.GetMessage(ctx, rec.ID, rec.APIKeyID)
	if err != nil {
		return rec, 0, err
	}
	updated.ErrorCategory = res.Category

	g.emitWebhook(ctx, "message."+string(updated.Status), updated)

	if sendErr != nil && errors.Is(sendErr, domain.ErrInsecureForbidden) {
		return updated, 0, sendErr
	}
	return updated, 0, nil
}

// ProcessDeliveryEvent mengorelasikan laporan bukti eksternal (DSN bounce/delivered dari IMAP atau webhook)
// ke catatan pesan di database dan menambahkan alamat hard-bounce ke suppression list.
func (g *Gateway) ProcessDeliveryEvent(ctx context.Context, ev domain.DeliveryEvent) (domain.MessageRecord, bool, error) {
	if ev.ProviderMessageID == "" && ev.MessageID == "" {
		return domain.MessageRecord{}, false, nil
	}

	var rec domain.MessageRecord
	var err error
	if ev.MessageID != "" {
		rec, err = g.store.GetMessage(ctx, ev.MessageID, "")
	} else {
		rec, err = g.store.FindMessageByProviderID(ctx, ev.ProviderMessageID)
	}
	if errors.Is(err, domain.ErrNotFound) {
		return domain.MessageRecord{}, false, nil
	}
	if err != nil {
		return domain.MessageRecord{}, false, err
	}

	if ev.Status != domain.StatusBounced && ev.Status != domain.StatusDelivered {
		return rec, false, nil
	}

	detail := ev.Reason
	if ev.EnhancedCode != "" && detail != "" {
		detail = fmt.Sprintf("[%s] %s", ev.EnhancedCode, detail)
	}

	if err := g.store.UpdateMessageResult(ctx, rec.ID, ev.Status, rec.ProviderMessageID, rec.SMTPCode, detail); err != nil {
		return domain.MessageRecord{}, false, err
	}

	if ev.Status == domain.StatusBounced && ev.Permanent && ev.Recipient != "" {
		_ = g.store.AddSuppression(ctx, domain.Suppression{
			Email:           ev.Recipient,
			Reason:          detail,
			SMTPCode:        550,
			SourceMessageID: rec.ID,
		})
	}

	updated, err := g.store.GetMessage(ctx, rec.ID, "")
	if err != nil {
		return domain.MessageRecord{}, false, err
	}
	g.emitWebhook(ctx, "message."+string(updated.Status), updated)
	return updated, true, nil
}

// maybeSuppressHardBounce hanya menambahkan suppression otomatis untuk penolakan 550/551/553
// saat penerima tunggal agar tidak salah memblokir penerima CC/lainnya pada email multi-penerima.
func (g *Gateway) maybeSuppressHardBounce(ctx context.Context, messageID string, recipients []string, smtpCode int, reason string) {
	if len(recipients) != 1 {
		return
	}
	// A sender quota or policy rejection can also use 550. Require recipient evidence.
	lower := strings.ToLower(reason)
	if !(strings.Contains(lower, "5.1.1") || strings.Contains(lower, "user unknown") || strings.Contains(lower, "no such user")) {
		return
	}
	if smtpCode != 550 && smtpCode != 551 && smtpCode != 553 {
		return
	}
	_ = g.store.AddSuppression(ctx, domain.Suppression{
		Email:           extractBareEmail(recipients[0]),
		Reason:          reason,
		SMTPCode:        smtpCode,
		SourceMessageID: messageID,
	})
}

func (g *Gateway) emitWebhook(ctx context.Context, eventType string, data any) {
	if g.webhooks == nil {
		return
	}
	_ = g.webhooks.EmitEvent(ctx, eventType, data)
}

func (g *Gateway) validateMessage(msg domain.Message) error {
	if strings.TrimSpace(msg.AccountID) == "" {
		return fmt.Errorf("%w: account_id is required", domain.ErrValidation)
	}
	if len(msg.To) == 0 {
		return fmt.Errorf("%w: at least one recipient in 'to' is required", domain.ErrValidation)
	}
	if strings.TrimSpace(msg.Subject) == "" {
		return fmt.Errorf("%w: subject is required", domain.ErrValidation)
	}
	if strings.TrimSpace(msg.TextBody) == "" && strings.TrimSpace(msg.HTMLBody) == "" {
		return fmt.Errorf("%w: text or html body is required", domain.ErrValidation)
	}

	recipients := collectRecipients(msg)
	if len(recipients) > g.limits.MaxRecipientsPerMessage {
		return fmt.Errorf("%w: recipient count %d exceeds limit %d", domain.ErrValidation, len(recipients), g.limits.MaxRecipientsPerMessage)
	}
	for _, addr := range recipients {
		if _, err := mail.ParseAddress(addr); err != nil {
			return fmt.Errorf("%w: invalid recipient %q", domain.ErrValidation, addr)
		}
	}
	if msg.ReplyTo != "" {
		if _, err := mail.ParseAddressList(msg.ReplyTo); err != nil {
			return fmt.Errorf("%w: invalid reply_to %q", domain.ErrValidation, msg.ReplyTo)
		}
	}

	var totalSize int64
	for _, att := range msg.Attachments {
		if strings.TrimSpace(att.Filename) == "" {
			return fmt.Errorf("%w: attachment filename is required", domain.ErrValidation)
		}
		size := int64(len(att.Data))
		if size > g.limits.MaxAttachmentBytes {
			return fmt.Errorf("%w: attachment %q exceeds max size (%d bytes)", domain.ErrValidation, att.Filename, g.limits.MaxAttachmentBytes)
		}
		totalSize += size
		if totalSize > g.limits.MaxTotalAttachmentsBytes {
			return fmt.Errorf("%w: total attachment size exceeds max (%d bytes)", domain.ErrValidation, g.limits.MaxTotalAttachmentsBytes)
		}
	}
	return nil
}

func extractBareEmail(raw string) string {
	if parsed, err := mail.ParseAddress(raw); err == nil {
		return strings.ToLower(strings.TrimSpace(parsed.Address))
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func collectRecipients(msg domain.Message) []string {
	out := make([]string, 0, len(msg.To)+len(msg.Cc)+len(msg.Bcc))
	out = append(out, msg.To...)
	out = append(out, msg.Cc...)
	out = append(out, msg.Bcc...)
	return out
}

func computePayloadHash(msg domain.Message) string {
	type attHash struct {
		Filename    string `json:"f"`
		ContentType string `json:"c"`
		SHA256      string `json:"s"`
	}
	atts := make([]attHash, 0, len(msg.Attachments))
	for _, a := range msg.Attachments {
		sum := sha256.Sum256(a.Data)
		atts = append(atts, attHash{
			Filename:    a.Filename,
			ContentType: a.ContentType,
			SHA256:      hex.EncodeToString(sum[:]),
		})
	}
	raw, _ := json.Marshal(struct {
		AccountID   string            `json:"a"`
		From        string            `json:"fr"`
		To          []string          `json:"to"`
		Cc          []string          `json:"cc"`
		Bcc         []string          `json:"bcc"`
		ReplyTo     string            `json:"rt"`
		Subject     string            `json:"sub"`
		Text        string            `json:"txt"`
		HTML        string            `json:"htm"`
		InReplyTo   string            `json:"irt"`
		References  []string          `json:"ref"`
		Headers     map[string]string `json:"hdr"`
		Attachments []attHash         `json:"att"`
	}{
		AccountID:   msg.AccountID,
		From:        strings.ToLower(strings.TrimSpace(msg.From)),
		To:          msg.To,
		Cc:          msg.Cc,
		Bcc:         msg.Bcc,
		ReplyTo:     msg.ReplyTo,
		Subject:     msg.Subject,
		Text:        msg.TextBody,
		HTML:        msg.HTMLBody,
		InReplyTo:   msg.InReplyTo,
		References:  msg.References,
		Headers:     msg.Headers,
		Attachments: atts,
	})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
