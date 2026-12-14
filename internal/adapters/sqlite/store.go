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
	attempt_count INTEGER NOT NULL DEFAULT 0,
	max_attempts INTEGER NOT NULL DEFAULT 5,
	next_attempt_at TEXT,
	provider_message_id TEXT NOT NULL DEFAULT '',
	smtp_code INTEGER NOT NULL DEFAULT 0,
	error_message TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(api_key_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS message_payloads (
	message_id TEXT PRIMARY KEY,
	payload_enc TEXT NOT NULL,
	created_at TEXT NOT NULL,
	FOREIGN KEY(message_id) REFERENCES messages(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS suppressions (
	email TEXT PRIMARY KEY,
	reason TEXT NOT NULL,
	smtp_code INTEGER NOT NULL DEFAULT 0,
	source_message_id TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhooks (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	url TEXT NOT NULL,
	secret_enc TEXT NOT NULL,
	events_json TEXT NOT NULL DEFAULT '[]',
	active INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
	id TEXT PRIMARY KEY,
	webhook_id TEXT NOT NULL,
	event_type TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	status TEXT NOT NULL,
	attempt_count INTEGER NOT NULL DEFAULT 0,
	max_attempts INTEGER NOT NULL DEFAULT 5,
	next_attempt_at TEXT,
	last_http_code INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	FOREIGN KEY(webhook_id) REFERENCES webhooks(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_messages_account_created ON messages(account_id, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_status_next ON messages(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_messages_provider_id ON messages(provider_message_id);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due ON webhook_deliveries(status, next_attempt_at);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}

	// Migrasi aman untuk database Fase 1 yang sudah ada sebelumnya.
	for _, stmt := range []string{
		`ALTER TABLE messages ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE messages ADD COLUMN max_attempts INTEGER NOT NULL DEFAULT 5`,
		`ALTER TABLE messages ADD COLUMN next_attempt_at TEXT`,
	} {
		_, err := s.db.Exec(stmt)
		if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return err
		}
	}
	return nil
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

func (s *Store) ReserveMessage(ctx context.Context, rec domain.MessageRecord, payload *domain.Message) (domain.MessageRecord, bool, error) {
	recipientsJSON, err := json.Marshal(rec.Recipients)
	if err != nil {
		return domain.MessageRecord{}, false, err
	}

	var payloadEnc string
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return domain.MessageRecord{}, false, err
		}
		payloadEnc, err = s.box.Encrypt(string(raw))
		if err != nil {
			return domain.MessageRecord{}, false, fmt.Errorf("encrypt message payload: %w", err)
		}
	}

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	rec.CreatedAt = now
	rec.UpdatedAt = now
	if rec.MaxAttempts <= 0 {
		rec.MaxAttempts = 5
	}

	var nextAttempt any
	if rec.NextAttemptAt != nil {
		nextAttempt = rec.NextAttemptAt.UTC().Format(time.RFC3339Nano)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.MessageRecord{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO messages (
	id, api_key_id, account_id, idempotency_key, payload_hash,
	from_address, recipients_json, subject, status,
	attempt_count, max_attempts, next_attempt_at,
	provider_message_id, smtp_code, error_message, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, '', ?, ?)`,
		rec.ID, rec.APIKeyID, rec.AccountID, rec.IdempotencyKey, rec.PayloadHash,
		rec.FromAddress, string(recipientsJSON), rec.Subject, string(rec.Status),
		rec.AttemptCount, rec.MaxAttempts, nextAttempt,
		nowStr, nowStr,
	)
	if err != nil {
		return domain.MessageRecord{}, false, err
	}

	inserted, _ := res.RowsAffected()
	if inserted == 1 {
		if payloadEnc != "" {
			if _, err := tx.ExecContext(ctx, `
INSERT INTO message_payloads (message_id, payload_enc, created_at) VALUES (?, ?, ?)`,
				rec.ID, payloadEnc, nowStr,
			); err != nil {
				return domain.MessageRecord{}, false, err
			}
		}
		if err := tx.Commit(); err != nil {
			return domain.MessageRecord{}, false, err
		}
		return rec, true, nil
	}

	existing, err := scanMessageRow(tx.QueryRowContext(ctx, selectMessageCols+`
WHERE api_key_id = ? AND idempotency_key = ?`, rec.APIKeyID, rec.IdempotencyKey))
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
SET status = ?,
    next_attempt_at = NULL,
    provider_message_id = CASE WHEN ? = '' THEN provider_message_id ELSE ? END,
    smtp_code = CASE WHEN ? = 0 THEN smtp_code ELSE ? END,
    error_message = ?,
    updated_at = ?
WHERE id = ?`,
		string(status), providerMsgID, providerMsgID, smtpCode, smtpCode, errMsg, nowStr, id,
	)
	return err
}

func (s *Store) ScheduleMessageRetry(ctx context.Context, id string, attemptCount int, nextAttemptAt time.Time, smtpCode int, errMsg string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = ?,
    attempt_count = ?,
    next_attempt_at = ?,
    smtp_code = ?,
    error_message = ?,
    updated_at = ?
WHERE id = ?`,
		string(domain.StatusRetryScheduled), attemptCount, nextAttemptAt.UTC().Format(time.RFC3339Nano),
		smtpCode, errMsg, nowStr, id,
	)
	return err
}

func (s *Store) DeleteMessagePayload(ctx context.Context, messageID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM message_payloads WHERE message_id = ?`, messageID)
	return err
}

func (s *Store) GetMessage(ctx context.Context, id string, apiKeyID string) (domain.MessageRecord, error) {
	query := selectMessageCols + ` WHERE id = ?`
	args := []any{id}
	if apiKeyID != "" {
		query += " AND api_key_id = ?"
		args = append(args, apiKeyID)
	}
	return scanMessageRow(s.db.QueryRowContext(ctx, query, args...))
}

func (s *Store) FindMessageByProviderID(ctx context.Context, providerMessageID string) (domain.MessageRecord, error) {
	clean := strings.TrimSpace(providerMessageID)
	if clean == "" {
		return domain.MessageRecord{}, domain.ErrNotFound
	}
	withAngles := clean
	if !strings.HasPrefix(withAngles, "<") {
		withAngles = "<" + withAngles + ">"
	}
	withoutAngles := strings.Trim(clean, "<>")

	return scanMessageRow(s.db.QueryRowContext(ctx, selectMessageCols+`
WHERE provider_message_id IN (?, ?, ?)
ORDER BY created_at DESC LIMIT 1`, clean, withAngles, withoutAngles))
}

func (s *Store) ListMessagesByStatus(ctx context.Context, status domain.SubmissionStatus, limit int) ([]domain.MessageRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, selectMessageCols+`
WHERE status = ?
ORDER BY updated_at DESC LIMIT ?`, string(status), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.MessageRecord, 0)
	for rows.Next() {
		rec, err := scanMessageRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// RecoverProcessingMessages memindahkan pesan yang tertinggal di status 'processing' akibat crash
// ke 'submission_unknown' (bukan diulang otomatis) untuk mencegah pengiriman ganda.
func (s *Store) RecoverProcessingMessages(ctx context.Context) (int64, error) {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = ?,
    next_attempt_at = NULL,
    error_message = 'gateway restarted while submission was in flight; outcome unknown',
    updated_at = ?
WHERE status = ?`,
		string(domain.StatusSubmissionUnknown), nowStr, string(domain.StatusProcessing),
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) ClaimNextMessageJob(ctx context.Context, now time.Time) (*domain.QueuedMessageJob, error) {
	nowStr := now.UTC().Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rec, err := scanMessageRow(tx.QueryRowContext(ctx, selectMessageCols+`
WHERE status IN ('queued', 'retry_scheduled')
  AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
ORDER BY created_at ASC
LIMIT 1`, nowStr))
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var payloadEnc string
	err = tx.QueryRowContext(ctx, `SELECT payload_enc FROM message_payloads WHERE message_id = ?`, rec.ID).Scan(&payloadEnc)
	if errors.Is(err, sql.ErrNoRows) {
		_, _ = tx.ExecContext(ctx, `UPDATE messages SET status = ?, error_message = 'missing outbox payload', updated_at = ? WHERE id = ?`,
			string(domain.StatusDeadLetter), nowStr, rec.ID)
		_ = tx.Commit()
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	rec.AttemptCount++
	rec.Status = domain.StatusProcessing
	if _, err := tx.ExecContext(ctx, `
UPDATE messages
SET status = ?, attempt_count = ?, next_attempt_at = NULL, updated_at = ?
WHERE id = ?`,
		string(domain.StatusProcessing), rec.AttemptCount, nowStr, rec.ID,
	); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	plain, err := s.box.Decrypt(payloadEnc)
	if err != nil {
		_ = s.UpdateMessageResult(ctx, rec.ID, domain.StatusDeadLetter, "", 0, "failed to decrypt outbox payload")
		return nil, err
	}

	var payload domain.Message
	if err := json.Unmarshal([]byte(plain), &payload); err != nil {
		_ = s.UpdateMessageResult(ctx, rec.ID, domain.StatusDeadLetter, "", 0, "corrupt outbox payload")
		return nil, err
	}

	return &domain.QueuedMessageJob{Record: rec, Payload: payload}, nil
}

func (s *Store) CountAccountSentSince(ctx context.Context, accountID string, since time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM messages
WHERE account_id = ?
  AND created_at >= ?
  AND status IN ('processing', 'smtp_accepted', 'provider_accepted', 'submission_unknown', 'delivered')`,
		accountID, since.UTC().Format(time.RFC3339Nano),
	).Scan(&count)
	return count, err
}

func (s *Store) GetAccountStats(ctx context.Context, account domain.Account, since time.Time) (domain.AccountStats, error) {
	sent, err := s.CountAccountSentSince(ctx, account.ID, since)
	if err != nil {
		return domain.AccountStats{}, err
	}

	var lastAccepted sql.NullString
	_ = s.db.QueryRowContext(ctx, `
SELECT updated_at FROM messages
WHERE account_id = ?
  AND status IN ('smtp_accepted', 'provider_accepted', 'delivered')
ORDER BY updated_at DESC LIMIT 1`, account.ID).Scan(&lastAccepted)

	var supCount, dlqCount int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM suppressions`).Scan(&supCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE account_id = ? AND status = 'dead_letter'`, account.ID).Scan(&dlqCount)

	remaining := account.DailyQuota - sent
	if remaining < 0 {
		remaining = 0
	}

	stats := domain.AccountStats{
		AccountID:       account.ID,
		DailyQuota:      account.DailyQuota,
		SentLast24h:     sent,
		RemainingQuota:  remaining,
		SuppressedCount: supCount,
		DLQCount:        dlqCount,
	}
	if lastAccepted.Valid {
		if t, err := time.Parse(time.RFC3339Nano, lastAccepted.String); err == nil {
			stats.LastAcceptedAt = &t
		}
	}
	return stats, nil
}

func (s *Store) AddSuppression(ctx context.Context, sup domain.Suppression) error {
	email := strings.ToLower(strings.TrimSpace(sup.Email))
	if email == "" {
		return nil
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO suppressions (email, reason, smtp_code, source_message_id, created_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(email) DO UPDATE SET
	reason = excluded.reason,
	smtp_code = excluded.smtp_code,
	source_message_id = excluded.source_message_id`,
		email, sup.Reason, sup.SMTPCode, sup.SourceMessageID, nowStr,
	)
	return err
}

func (s *Store) IsSuppressed(ctx context.Context, email string) (bool, domain.Suppression, error) {
	clean := strings.ToLower(strings.TrimSpace(email))
	var sup domain.Suppression
	var createdStr string
	err := s.db.QueryRowContext(ctx, `
SELECT email, reason, smtp_code, source_message_id, created_at
FROM suppressions WHERE email = ?`, clean).Scan(
		&sup.Email, &sup.Reason, &sup.SMTPCode, &sup.SourceMessageID, &createdStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return false, domain.Suppression{}, nil
	}
	if err != nil {
		return false, domain.Suppression{}, err
	}
	sup.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	return true, sup, nil
}

func (s *Store) ListSuppressions(ctx context.Context, limit int) ([]domain.Suppression, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT email, reason, smtp_code, source_message_id, created_at
FROM suppressions ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.Suppression, 0)
	for rows.Next() {
		var sup domain.Suppression
		var createdStr string
		if err := rows.Scan(&sup.Email, &sup.Reason, &sup.SMTPCode, &sup.SourceMessageID, &createdStr); err != nil {
			return nil, err
		}
		sup.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		out = append(out, sup)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSuppression(ctx context.Context, email string) error {
	clean := strings.ToLower(strings.TrimSpace(email))
	res, err := s.db.ExecContext(ctx, `DELETE FROM suppressions WHERE email = ?`, clean)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) CreateWebhook(ctx context.Context, hook domain.Webhook) error {
	secretEnc, err := s.box.Encrypt(hook.Secret)
	if err != nil {
		return fmt.Errorf("encrypt webhook secret: %w", err)
	}
	eventsJSON, err := json.Marshal(hook.Events)
	if err != nil {
		return err
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `
INSERT INTO webhooks (id, name, url, secret_enc, events_json, active, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
		hook.ID, hook.Name, hook.URL, secretEnc, string(eventsJSON), boolToInt(hook.Active), nowStr,
	)
	return err
}

func (s *Store) GetWebhook(ctx context.Context, id string) (domain.Webhook, error) {
	return s.scanWebhook(s.db.QueryRowContext(ctx, `
SELECT id, name, url, secret_enc, events_json, active, created_at
FROM webhooks WHERE id = ?`, id), true)
}

func (s *Store) ListWebhooks(ctx context.Context) ([]domain.Webhook, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, url, secret_enc, events_json, active, created_at
FROM webhooks ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.Webhook, 0)
	for rows.Next() {
		hook, err := s.scanWebhook(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, hook)
	}
	return out, rows.Err()
}

func (s *Store) DeleteWebhook(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM webhooks WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) EnqueueWebhookDelivery(ctx context.Context, d domain.WebhookDelivery) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	if d.MaxAttempts <= 0 {
		d.MaxAttempts = 5
	}
	if d.Status == "" {
		d.Status = "pending"
	}
	var nextAttempt any = nowStr
	if d.NextAttemptAt != nil {
		nextAttempt = d.NextAttemptAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO webhook_deliveries (
	id, webhook_id, event_type, payload_json, status,
	attempt_count, max_attempts, next_attempt_at,
	last_http_code, last_error, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?)`,
		d.ID, d.WebhookID, d.EventType, d.PayloadJSON, d.Status,
		d.AttemptCount, d.MaxAttempts, nextAttempt, nowStr, nowStr,
	)
	return err
}

func (s *Store) ClaimNextWebhookDelivery(ctx context.Context, now time.Time) (*domain.WebhookDelivery, error) {
	nowStr := now.UTC().Format(time.RFC3339Nano)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var d domain.WebhookDelivery
	var nextStr sql.NullString
	var createdStr, updatedStr string

	err = tx.QueryRowContext(ctx, `
SELECT id, webhook_id, event_type, payload_json, status,
       attempt_count, max_attempts, next_attempt_at,
       last_http_code, last_error, created_at, updated_at
FROM webhook_deliveries
WHERE status = 'pending'
  AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
ORDER BY created_at ASC
LIMIT 1`, nowStr).Scan(
		&d.ID, &d.WebhookID, &d.EventType, &d.PayloadJSON, &d.Status,
		&d.AttemptCount, &d.MaxAttempts, &nextStr,
		&d.LastHTTPCode, &d.LastError, &createdStr, &updatedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	d.AttemptCount++
	d.Status = "delivering"
	if _, err := tx.ExecContext(ctx, `
UPDATE webhook_deliveries SET status = 'delivering', attempt_count = ?, updated_at = ? WHERE id = ?`,
		d.AttemptCount, nowStr, d.ID,
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	d.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	d.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	if nextStr.Valid {
		if t, err := time.Parse(time.RFC3339Nano, nextStr.String); err == nil {
			d.NextAttemptAt = &t
		}
	}
	return &d, nil
}

func (s *Store) UpdateWebhookDelivery(ctx context.Context, id string, status string, attemptCount int, nextAttemptAt *time.Time, httpCode int, lastErr string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	var nextVal any
	if nextAttemptAt != nil {
		nextVal = nextAttemptAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE webhook_deliveries
SET status = ?, attempt_count = ?, next_attempt_at = ?, last_http_code = ?, last_error = ?, updated_at = ?
WHERE id = ?`,
		status, attemptCount, nextVal, httpCode, lastErr, nowStr, id,
	)
	return err
}

const selectMessageCols = `
SELECT id, api_key_id, account_id, idempotency_key, payload_hash,
       from_address, recipients_json, subject, status,
       attempt_count, max_attempts, next_attempt_at,
       provider_message_id, smtp_code, error_message, created_at, updated_at
FROM messages`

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

func (s *Store) scanWebhook(row scanner, decryptSecret bool) (domain.Webhook, error) {
	var h domain.Webhook
	var secretEnc, eventsJSON, createdStr string
	var active int

	err := row.Scan(&h.ID, &h.Name, &h.URL, &secretEnc, &eventsJSON, &active, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Webhook{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.Webhook{}, err
	}

	_ = json.Unmarshal([]byte(eventsJSON), &h.Events)
	h.Active = active == 1
	h.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)

	if decryptSecret && secretEnc != "" {
		plain, err := s.box.Decrypt(secretEnc)
		if err != nil {
			return domain.Webhook{}, err
		}
		h.Secret = plain
	}
	return h, nil
}

func scanMessageRow(row scanner) (domain.MessageRecord, error) {
	var rec domain.MessageRecord
	var recipientsJSON, status, createdStr, updatedStr string
	var nextAttempt sql.NullString

	err := row.Scan(
		&rec.ID, &rec.APIKeyID, &rec.AccountID, &rec.IdempotencyKey, &rec.PayloadHash,
		&rec.FromAddress, &recipientsJSON, &rec.Subject, &status,
		&rec.AttemptCount, &rec.MaxAttempts, &nextAttempt,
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
	if nextAttempt.Valid {
		if t, err := time.Parse(time.RFC3339Nano, nextAttempt.String); err == nil {
			rec.NextAttemptAt = &t
		}
	}
	return rec, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
