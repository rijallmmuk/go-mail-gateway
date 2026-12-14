package ports

import (
	"context"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

// Store adalah port persistensi (default SQLite WAL; siap ditambah driver MySQL 8+/MariaDB).
type Store interface {
	Close() error
	Ping(ctx context.Context) error

	UpsertAccount(ctx context.Context, account domain.Account) error
	GetAccount(ctx context.Context, id string) (domain.Account, error)
	ListAccounts(ctx context.Context) ([]domain.Account, error)
	DeleteAccount(ctx context.Context, id string) error

	CreateAPIKey(ctx context.Context, key domain.APIKey) error
	GetAPIKeyByHash(ctx context.Context, hash string) (domain.APIKey, error)
	ListAPIKeys(ctx context.Context) ([]domain.APIKey, error)

	// ReserveMessage memeriksa idempotency dan membuat catatan pesan awal secara atomik.
	// Bila payload non-nil (mode async/outbox), payload disimpan terenkripsi untuk diproses worker.
	ReserveMessage(ctx context.Context, rec domain.MessageRecord, payload *domain.Message) (existing domain.MessageRecord, created bool, err error)
	UpdateMessageResult(ctx context.Context, id string, status domain.SubmissionStatus, providerMsgID string, smtpCode int, errMsg string) error
	ScheduleMessageRetry(ctx context.Context, id string, attemptCount int, nextAttemptAt time.Time, smtpCode int, errMsg string) error
	DeleteMessagePayload(ctx context.Context, messageID string) error
	GetMessage(ctx context.Context, id string, apiKeyID string) (domain.MessageRecord, error)
	FindMessageByProviderID(ctx context.Context, providerMessageID string) (domain.MessageRecord, error)
	ListMessagesByStatus(ctx context.Context, status domain.SubmissionStatus, limit int) ([]domain.MessageRecord, error)

	// Outbox worker primitives & account stats.
	RecoverProcessingMessages(ctx context.Context) (int64, error)
	ClaimNextMessageJob(ctx context.Context, now time.Time) (*domain.QueuedMessageJob, error)
	CountAccountSentSince(ctx context.Context, accountID string, since time.Time) (int, error)
	GetAccountStats(ctx context.Context, account domain.Account, since time.Time) (domain.AccountStats, error)

	// Suppression list (hard bounce protection).
	AddSuppression(ctx context.Context, sup domain.Suppression) error
	IsSuppressed(ctx context.Context, email string) (bool, domain.Suppression, error)
	ListSuppressions(ctx context.Context, limit int) ([]domain.Suppression, error)
	DeleteSuppression(ctx context.Context, email string) error

	// Webhooks & durable webhook outbox.
	CreateWebhook(ctx context.Context, hook domain.Webhook) error
	GetWebhook(ctx context.Context, id string) (domain.Webhook, error)
	ListWebhooks(ctx context.Context) ([]domain.Webhook, error)
	DeleteWebhook(ctx context.Context, id string) error
	EnqueueWebhookDelivery(ctx context.Context, d domain.WebhookDelivery) error
	ClaimNextWebhookDelivery(ctx context.Context, now time.Time) (*domain.WebhookDelivery, error)
	UpdateWebhookDelivery(ctx context.Context, id string, status string, attemptCount int, nextAttemptAt *time.Time, httpCode int, lastErr string) error
}
