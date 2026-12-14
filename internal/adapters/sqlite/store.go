package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/rijallmmuk/go-mail-gateway/internal/crypto"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

type Store struct {
	db  *sql.DB
	box *crypto.SecretBox
}

func Open(path string, box *crypto.SecretBox) (*Store, error) {
	if box == nil {
		return nil, errors.New("secret box is required")
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create sqlite directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Satu koneksi tulis pada SQLite WAL mencegah SQLITE_BUSY antar goroutine.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	s := &Store{db: db, box: box}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}

	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		_ = os.Chmod(path, 0o600)
	}

	return s, nil
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS accounts (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	provider TEXT NOT NULL,
	from_address TEXT NOT NULL,
	from_name TEXT NOT NULL DEFAULT '',
	smtp_host TEXT NOT NULL,
	smtp_port INTEGER NOT NULL,
	smtp_username TEXT NOT NULL DEFAULT '',
	secret_enc TEXT NOT NULL DEFAULT '',
	tls_mode TEXT NOT NULL,
	auth_mode TEXT NOT NULL,
	daily_quota INTEGER NOT NULL DEFAULT 450,
	rate_limit_per_min INTEGER NOT NULL DEFAULT 20,
	active INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	key_hash TEXT NOT NULL UNIQUE,
	allowed_accounts_json TEXT NOT NULL DEFAULT '[]',
	active INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
	id TEXT PRIMARY KEY,
	api_key_id TEXT NOT NULL,
	account_id TEXT NOT NULL,
	idempotency_key TEXT NOT NULL,
	payload_hash TEXT NOT NULL,
	from_address TEXT NOT NULL,
	recipients_json TEXT NOT NULL,
	subject TEXT NOT NULL,
	status TEXT NOT NULL,
	provider_message_id TEXT NOT NULL DEFAULT '',
	smtp_code INTEGER NOT NULL DEFAULT 0,
	error_message TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(api_key_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_messages_account_created ON messages(account_id, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_status ON messages(status);
`
	_, err := s.db.Exec(schema)
	return err
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) UpsertAccount(ctx context.Context, acc domain.Account) error {
	secretEnc, err := s.box.Encrypt(acc.Secret)
	if err != nil {
		return fmt.Errorf("encrypt account secret: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	created := now
	if !acc.CreatedAt.IsZero() {
		created = acc.CreatedAt.UTC().Format(time.RFC3339Nano)
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO accounts (
	id, name, provider, from_address, from_name,
	smtp_host, smtp_port, smtp_username, secret_enc,
	tls_mode, auth_mode, daily_quota, rate_limit_per_min,
	active, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	name = excluded.name,
	provider = excluded.provider,
	from_address = excluded.from_address,
	from_name = excluded.from_name,
	smtp_host = excluded.smtp_host,
	smtp_port = excluded.smtp_port,
	smtp_username = excluded.smtp_username,
	secret_enc = CASE WHEN excluded.secret_enc = '' THEN accounts.secret_enc ELSE excluded.secret_enc END,
	tls_mode = excluded.tls_mode,
	auth_mode = excluded.auth_mode,
	daily_quota = excluded.daily_quota,
	rate_limit_per_min = excluded.rate_limit_per_min,
	active = excluded.active,
	updated_at = excluded.updated_at
`,
		acc.ID, acc.Name, string(acc.Provider), acc.FromAddress, acc.FromName,
		acc.SMTPHost, acc.SMTPPort, acc.SMTPUsername, secretEnc,
		string(acc.TLSMode), string(acc.AuthMode), acc.DailyQuota, acc.RateLimitPerMin,
		boolToInt(acc.Active), created, now,
	)
	return err
}

func (s *Store) GetAccount(ctx context.Context, id string) (domain.Account, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT id, name, provider, from_address, from_name,
       smtp_host, smtp_port, smtp_username, secret_enc,
       tls_mode, auth_mode, daily_quota, rate_limit_per_min,
       active, created_at, updated_at
FROM accounts WHERE id = ?`, id)

	return s.scanAccount(row, true)
}

func (s *Store) ListAccounts(ctx context.Context) ([]domain.Account, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, provider, from_address, from_name,
       smtp_host, smtp_port, smtp_username, secret_enc,
       tls_mode, auth_mode, daily_quota, rate_limit_per_min,
       active, created_at, updated_at
FROM accounts ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	accounts := make([]domain.Account, 0)
	for rows.Next() {
		acc, err := s.scanAccount(rows, false)
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, acc)
	}
	return accounts, rows.Err()
}

func (s *Store) DeleteAccount(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM accounts WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) CreateAPIKey(ctx context.Context, key domain.APIKey) error {
	allowedJSON, err := json.Marshal(key.AllowedAccounts)
	if err != nil {
		return err
	}
	created := time.Now().UTC().Format(time.RFC3339Nano)
	if !key.CreatedAt.IsZero() {
		created = key.CreatedAt.UTC().Format(time.RFC3339Nano)
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO api_keys (id, name, key_hash, allowed_accounts_json, active, created_at)
VALUES (?, ?, ?, ?, ?, ?)`,
		key.ID, key.Name, key.KeyHash, string(allowedJSON), boolToInt(key.Active), created,
	)
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return domain.ErrAlreadyExists
	}
	return err
}

func (s *Store) GetAPIKeyByHash(ctx context.Context, hash string) (domain.APIKey, error) {
	var k domain.APIKey
	var allowedJSON, createdStr string
	var active int

	err := s.db.QueryRowContext(ctx, `
SELECT id, name, key_hash, allowed_accounts_json, active, created_at
FROM api_keys WHERE key_hash = ?`, hash).Scan(
		&k.ID, &k.Name, &k.KeyHash, &allowedJSON, &active, &createdStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.APIKey{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.APIKey{}, err
	}
	_ = json.Unmarshal([]byte(allowedJSON), &k.AllowedAccounts)
	k.Active = active == 1
	k.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	return k, nil
}

func (s *Store) ListAPIKeys(ctx context.Context) ([]domain.APIKey, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, key_hash, allowed_accounts_json, active, created_at
FROM api_keys ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	keys := make([]domain.APIKey, 0)
	for rows.Next() {
		var k domain.APIKey
		var allowedJSON, createdStr string
		var active int
		if err := rows.Scan(&k.ID, &k.Name, &k.KeyHash, &allowedJSON, &active, &createdStr); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(allowedJSON), &k.AllowedAccounts)
		k.Active = active == 1
		k.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (s *Store) ReserveMessage(ctx context.Context, rec domain.MessageRecord) (domain.MessageRecord, bool, error) {
	recipientsJSON, err := json.Marshal(rec.Recipients)
	if err != nil {
		return domain.MessageRecord{}, false, err
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	rec.CreatedAt = now
	rec.UpdatedAt = now

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.MessageRecord{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO messages (
	id, api_key_id, account_id, idempotency_key, payload_hash,
	from_address, recipients_json, subject, status,
	provider_message_id, smtp_code, error_message, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, '', ?, ?)`,
		rec.ID, rec.APIKeyID, rec.AccountID, rec.IdempotencyKey, rec.PayloadHash,
		rec.FromAddress, string(recipientsJSON), rec.Subject, string(rec.Status),
		nowStr, nowStr,
	)
	if err != nil {
		return domain.MessageRecord{}, false, err
	}

	inserted, _ := res.RowsAffected()
	if inserted == 1 {
		if err := tx.Commit(); err != nil {
			return domain.MessageRecord{}, false, err
		}
		return rec, true, nil
	}

	// Kunci idempotency sudah pernah dipakai: ambil record lama & cocokkan hash payload.
	existing, err := scanMessageRow(tx.QueryRowContext(ctx, `
SELECT id, api_key_id, account_id, idempotency_key, payload_hash,
       from_address, recipients_json, subject, status,
       provider_message_id, smtp_code, error_message, created_at, updated_at
FROM messages WHERE api_key_id = ? AND idempotency_key = ?`, rec.APIKeyID, rec.IdempotencyKey))
	if err != nil {
		return domain.MessageRecord{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return domain.MessageRecord{}, false, err
	}

	if existing.PayloadHash != rec.PayloadHash {
		return domain.MessageRecord{}, false, domain.ErrIdempotencyClash
	}
	return existing, false, nil
}

func (s *Store) UpdateMessageResult(ctx context.Context, id string, status domain.SubmissionStatus, providerMsgID string, smtpCode int, errMsg string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = ?, provider_message_id = ?, smtp_code = ?, error_message = ?, updated_at = ?
WHERE id = ?`,
		string(status), providerMsgID, smtpCode, errMsg, nowStr, id,
	)
	return err
}

func (s *Store) GetMessage(ctx context.Context, id string, apiKeyID string) (domain.MessageRecord, error) {
	query := `
SELECT id, api_key_id, account_id, idempotency_key, payload_hash,
       from_address, recipients_json, subject, status,
       provider_message_id, smtp_code, error_message, created_at, updated_at
FROM messages WHERE id = ?`
	args := []any{id}
	if apiKeyID != "" {
		query += " AND api_key_id = ?"
		args = append(args, apiKeyID)
	}
	return scanMessageRow(s.db.QueryRowContext(ctx, query, args...))
}

func (s *Store) CountAccountSentSince(ctx context.Context, accountID string, since time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM messages
WHERE account_id = ?
  AND created_at >= ?
  AND status IN ('processing', 'smtp_accepted', 'submission_unknown', 'delivered')`,
		accountID, since.UTC().Format(time.RFC3339Nano),
	).Scan(&count)
	return count, err
}

type scanner interface {
	Scan(dest ...any) error
}

func (s *Store) scanAccount(row scanner, decryptSecret bool) (domain.Account, error) {
	var acc domain.Account
	var provider, secretEnc, tlsMode, authMode, createdStr, updatedStr string
	var active int

	err := row.Scan(
		&acc.ID, &acc.Name, &provider, &acc.FromAddress, &acc.FromName,
		&acc.SMTPHost, &acc.SMTPPort, &acc.SMTPUsername, &secretEnc,
		&tlsMode, &authMode, &acc.DailyQuota, &acc.RateLimitPerMin,
		&active, &createdStr, &updatedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Account{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.Account{}, err
	}

	acc.Provider = domain.ProviderType(provider)
	acc.TLSMode = domain.TLSMode(tlsMode)
	acc.AuthMode = domain.AuthMode(authMode)
	acc.Active = active == 1
	acc.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	acc.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)

	if decryptSecret && secretEnc != "" {
		plain, err := s.box.Decrypt(secretEnc)
		if err != nil {
			return domain.Account{}, err
		}
		acc.Secret = plain
	}

	return acc, nil
}

func scanMessageRow(row scanner) (domain.MessageRecord, error) {
	var rec domain.MessageRecord
	var recipientsJSON, status, createdStr, updatedStr string

	err := row.Scan(
		&rec.ID, &rec.APIKeyID, &rec.AccountID, &rec.IdempotencyKey, &rec.PayloadHash,
		&rec.FromAddress, &recipientsJSON, &rec.Subject, &status,
		&rec.ProviderMessageID, &rec.SMTPCode, &rec.ErrorMessage, &createdStr, &updatedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.MessageRecord{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.MessageRecord{}, err
	}

	_ = json.Unmarshal([]byte(recipientsJSON), &rec.Recipients)
	rec.Status = domain.SubmissionStatus(status)
	rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	rec.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return rec, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
