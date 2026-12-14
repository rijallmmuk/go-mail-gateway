package domain

import "time"

// SubmissionStatus mengikuti bukti nyata protokol (RFC 5321 / 3461 / 3464) tanpa mengarang status delivered.
type SubmissionStatus string

const (
	StatusQueued            SubmissionStatus = "queued"
	StatusProcessing        SubmissionStatus = "processing"
	StatusSMTPAccepted      SubmissionStatus = "smtp_accepted"
	StatusProviderAccepted  SubmissionStatus = "provider_accepted"
	StatusSMTPRejected      SubmissionStatus = "smtp_rejected"
	StatusRetryScheduled    SubmissionStatus = "retry_scheduled"
	StatusDeadLetter        SubmissionStatus = "dead_letter"
	StatusSubmissionUnknown SubmissionStatus = "submission_unknown"
	StatusBounced           SubmissionStatus = "bounced"
	StatusDelivered         SubmissionStatus = "delivered"
)

// ErrorCategory mengklasifikasikan penyebab kegagalan secara terstruktur agar klien tidak perlu menebak regex teks.
type ErrorCategory string

const (
	ErrCatNone               ErrorCategory = ""
	ErrCatAuthFailed         ErrorCategory = "auth_failed"
	ErrCatQuotaExceeded      ErrorCategory = "quota_exceeded"
	ErrCatRateLimited        ErrorCategory = "rate_limited"
	ErrCatPermanentRecipient ErrorCategory = "permanent_recipient"
	ErrCatTLSError           ErrorCategory = "tls_error"
	ErrCatConnectionError    ErrorCategory = "connection_error"
	ErrCatSubmissionUnknown  ErrorCategory = "submission_unknown"
	ErrCatUnknown            ErrorCategory = "unknown"
)

type VerifyResult struct {
	OK        bool          `json:"ok"`
	Skipped   bool          `json:"skipped,omitempty"`
	Category  ErrorCategory `json:"error_category,omitempty"`
	SMTPCode  int           `json:"smtp_code,omitempty"`
	Error     string        `json:"error,omitempty"`
	CheckedAt time.Time     `json:"checked_at"`
}

type AccountStats struct {
	AccountID       string     `json:"account_id"`
	DailyQuota      int        `json:"daily_quota"`
	SentLast24h     int        `json:"sent_last_24h"`
	RemainingQuota  int        `json:"remaining_quota"`
	LastAcceptedAt  *time.Time `json:"last_accepted_at,omitempty"`
	SuppressedCount int        `json:"suppressed_count"`
	DLQCount        int        `json:"dlq_count"`
}

type Attachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type,omitempty"`
	Data        []byte `json:"data"`
}

type Message struct {
	AccountID   string            `json:"account_id"`
	From        string            `json:"from,omitempty"`
	FromName    string            `json:"from_name,omitempty"`
	To          []string          `json:"to"`
	Cc          []string          `json:"cc,omitempty"`
	Bcc         []string          `json:"bcc,omitempty"`
	ReplyTo     string            `json:"reply_to,omitempty"`
	Subject     string            `json:"subject"`
	TextBody    string            `json:"text,omitempty"`
	HTMLBody    string            `json:"html,omitempty"`
	MessageID   string            `json:"message_id,omitempty"`
	InReplyTo   string            `json:"in_reply_to,omitempty"`
	References  []string          `json:"references,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Attachments []Attachment      `json:"attachments,omitempty"`
}

type ProviderCapabilities struct {
	SupportsAttachments bool `json:"supports_attachments"`
	SupportsDSN         bool `json:"supports_dsn"`
	SupportsWebhooks    bool `json:"supports_webhooks"`
}

type SubmissionResult struct {
	ProviderMessageID string
	Status            SubmissionStatus
	AcceptedAt        time.Time
	SMTPCode          int
	EnhancedCode      string
	Category          ErrorCategory
	Temporary         bool
	Detail            string
}

// DeliveryEvent dipakai oleh DeliveryEventSource (IMAP bounce, Gmail API, atau ingest DSN) untuk korelasi bukti delivery.
type DeliveryEvent struct {
	MessageID         string           `json:"message_id,omitempty"`
	ProviderMessageID string           `json:"provider_message_id"`
	Status            SubmissionStatus `json:"status"`
	Recipient         string           `json:"recipient"`
	EnhancedCode      string           `json:"enhanced_code,omitempty"`
	Permanent         bool             `json:"permanent"`
	Reason            string           `json:"reason"`
	OccurredAt        time.Time        `json:"occurred_at"`
}

type MessageRecord struct {
	ID                string           `json:"id"`
	APIKeyID          string           `json:"api_key_id"`
	AccountID         string           `json:"account_id"`
	IdempotencyKey    string           `json:"idempotency_key"`
	PayloadHash       string           `json:"-"`
	FromAddress       string           `json:"from_address"`
	Recipients        []string         `json:"recipients"`
	Subject           string           `json:"subject"`
	Status            SubmissionStatus `json:"status"`
	AttemptCount      int              `json:"attempt_count"`
	MaxAttempts       int              `json:"max_attempts"`
	NextAttemptAt     *time.Time       `json:"next_attempt_at,omitempty"`
	ProviderMessageID string           `json:"provider_message_id,omitempty"`
	SMTPCode          int              `json:"smtp_code,omitempty"`
	ErrorCategory     ErrorCategory    `json:"error_category,omitempty"`
	ErrorMessage      string           `json:"error_message,omitempty"`
	CreatedAt         time.Time        `json:"created_at"`
	UpdatedAt         time.Time        `json:"updated_at"`
}

type QueuedMessageJob struct {
	Record  MessageRecord
	Payload Message
}

type Suppression struct {
	Email           string    `json:"email"`
	Reason          string    `json:"reason"`
	SMTPCode        int       `json:"smtp_code,omitempty"`
	SourceMessageID string    `json:"source_message_id,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}
