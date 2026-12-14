package domain

import "time"

// SubmissionStatus mengikuti bukti nyata protokol (RFC 5321 / 3461) tanpa mengarang status delivered.
type SubmissionStatus string

const (
	StatusQueued            SubmissionStatus = "queued"
	StatusProcessing        SubmissionStatus = "processing"
	StatusSMTPAccepted      SubmissionStatus = "smtp_accepted"
	StatusSMTPRejected      SubmissionStatus = "smtp_rejected"
	StatusRetryScheduled    SubmissionStatus = "retry_scheduled"
	StatusSubmissionUnknown SubmissionStatus = "submission_unknown"
	StatusBounced           SubmissionStatus = "bounced"
	StatusDelivered         SubmissionStatus = "delivered"
)

type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

type Message struct {
	AccountID  string
	From       string
	FromName   string
	To         []string
	Cc         []string
	Bcc        []string
	ReplyTo    string
	Subject    string
	TextBody   string
	HTMLBody   string
	MessageID  string
	InReplyTo  string
	References []string
	Headers    map[string]string
	Attachments []Attachment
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

// DeliveryEvent dipakai oleh DeliveryEventSource (IMAP bounce, Gmail API, webhook provider) pada Fase 2+.
type DeliveryEvent struct {
	MessageID         string           `json:"message_id"`
	ProviderMessageID string           `json:"provider_message_id"`
	Status            SubmissionStatus `json:"status"`
	Recipient         string           `json:"recipient"`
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
	ProviderMessageID string           `json:"provider_message_id,omitempty"`
	SMTPCode          int              `json:"smtp_code,omitempty"`
	ErrorMessage      string           `json:"error_message,omitempty"`
	CreatedAt         time.Time        `json:"created_at"`
	UpdatedAt         time.Time        `json:"updated_at"`
}
