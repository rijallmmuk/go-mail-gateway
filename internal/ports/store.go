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
	// Bila kunci idempotency sudah ada dengan payloadHash identik, mengembalikan record lama + created=false.
	// Bila payloadHash berbeda, mengembalikan domain.ErrIdempotencyClash.
	ReserveMessage(ctx context.Context, rec domain.MessageRecord) (existing domain.MessageRecord, created bool, err error)
	UpdateMessageResult(ctx context.Context, id string, status domain.SubmissionStatus, providerMsgID string, smtpCode int, errMsg string) error
	GetMessage(ctx context.Context, id string, apiKeyID string) (domain.MessageRecord, error)

	// CountAccountSentOnDate menghitung pesan yang sudah memakan kuota akun pada tanggal UTC/lokal terkait.
	CountAccountSentSince(ctx context.Context, accountID string, since time.Time) (int, error)
}
