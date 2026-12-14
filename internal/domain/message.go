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
