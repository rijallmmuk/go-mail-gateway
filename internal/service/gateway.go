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
	AllowInsecureSMTP        bool
}

type Gateway struct {
	store     ports.Store
	providers map[domain.ProviderType]ports.EmailProvider
	limiter   *AccountRateLimiter
	limits    Limits
}

func NewGateway(store ports.Store, providers map[domain.ProviderType]ports.EmailProvider, limits Limits) *Gateway {
	if limits.MaxAttachmentBytes <= 0 {
		limits.MaxAttachmentBytes = 10 * 1024 * 1024
	}
	if limits.MaxTotalAttachmentsBytes <= 0 {
		limits.MaxTotalAttachmentsBytes = 15 * 1024 * 1024
	}
	if limits.MaxRecipientsPerMessage <= 0 {
		limits.MaxRecipientsPerMessage = 50
	}
	return &Gateway{
		store:     store,
		providers: providers,
		limiter:   NewAccountRateLimiter(),
		limits:    limits,
	}
}

func (g *Gateway) UpsertAccount(ctx context.Context, acc domain.Account) (domain.Account, error) {
	acc.ID = strings.TrimSpace(acc.ID)
	acc.Name = strings.TrimSpace(acc.Name)
	acc.FromAddress = strings.ToLower(strings.TrimSpace(acc.FromAddress))
	acc.SMTPHost = strings.TrimSpace(acc.SMTPHost)

	if acc.ID == "" || acc.Name == "" || acc.FromAddress == "" || acc.SMTPHost == "" {
		return domain.Account{}, fmt.Errorf("%w: id, name, from_address, and smtp_host are required", domain.ErrValidation)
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

type SendResponse struct {
	Record     domain.MessageRecord `json:"message"`
	Replayed   bool                 `json:"replayed"`
	RetryAfter int                  `json:"retry_after_seconds,omitempty"`
}

func (g *Gateway) SendMessage(ctx context.Context, apiKey domain.APIKey, idempotencyKey string, msg domain.Message) (SendResponse, error) {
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

	provider, ok := g.providers[account.Provider]
	if !ok {
		return SendResponse{}, fmt.Errorf("%w: provider %q not registered", domain.ErrValidation, account.Provider)
	}

	allRecipients := collectRecipients(msg)
	payloadHash := computePayloadHash(msg)

	rec := domain.MessageRecord{
		ID:             uuid.NewString(),
		APIKeyID:       apiKey.ID,
		AccountID:      account.ID,
		IdempotencyKey: idempotencyKey,
		PayloadHash:    payloadHash,
		FromAddress:    account.FromAddress,
		Recipients:     allRecipients,
		Subject:        msg.Subject,
		Status:         domain.StatusProcessing,
	}

	existing, created, err := g.store.ReserveMessage(ctx, rec)
	if err != nil {
		return SendResponse{}, err
	}
	if !created {
		return SendResponse{Record: existing, Replayed: true}, nil
	}

	// Cek kuota harian persisten (mulai awal hari UTC) sebelum mengirim.
	startOfDay := time.Now().UTC().Truncate(24 * time.Hour)
	sentToday, err := g.store.CountAccountSentSince(ctx, account.ID, startOfDay)
	if err != nil {
		_ = g.store.UpdateMessageResult(ctx, existing.ID, domain.StatusSMTPRejected, "", 0, "quota check failed")
		return SendResponse{}, err
	}
	// sentToday sudah mencakup record 'processing' ini, jadi cek > DailyQuota.
	if sentToday > account.DailyQuota {
		_ = g.store.UpdateMessageResult(ctx, existing.ID, domain.StatusSMTPRejected, "", 0, domain.ErrQuotaExceeded.Error())
		return SendResponse{}, domain.ErrQuotaExceeded
	}

	if allowed, retryAfter := g.limiter.Allow(account.ID, account.RateLimitPerMin); !allowed {
		_ = g.store.UpdateMessageResult(ctx, existing.ID, domain.StatusSMTPRejected, "", 0, domain.ErrRateLimited.Error())
		return SendResponse{RetryAfter: int(retryAfter.Seconds())}, domain.ErrRateLimited
	}

	res, sendErr := provider.Send(ctx, account, msg)
	errText := ""
	if sendErr != nil {
		errText = sendErr.Error()
		if res.Status == "" {
			res.Status = domain.StatusSMTPRejected
		}
	}

	if err := g.store.UpdateMessageResult(ctx, existing.ID, res.Status, res.ProviderMessageID, res.SMTPCode, errText); err != nil {
		return SendResponse{}, err
	}

	updated, err := g.store.GetMessage(ctx, existing.ID, apiKey.ID)
	if err != nil {
		return SendResponse{}, err
	}

	if sendErr != nil && errors.Is(sendErr, domain.ErrInsecureForbidden) {
		return SendResponse{Record: updated}, sendErr
	}

	return SendResponse{Record: updated, Replayed: false}, nil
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
		if _, err := mail.ParseAddress(msg.ReplyTo); err != nil {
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
