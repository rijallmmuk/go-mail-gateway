package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	gomysql "github.com/go-sql-driver/mysql"

	"github.com/rijallmmuk/go-mail-gateway/internal/crypto"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

// Store mengimplementasikan ports.Store untuk MySQL 8.0+ / MariaDB 10.6+
// dengan SELECT ... FOR UPDATE SKIP LOCKED agar aman untuk deployment multi-replica.
type Store struct {
	db  *sql.DB
	box *crypto.SecretBox
}

// NormalizeDSN memastikan parameter keamanan & zona waktu UTC selalu aktif pada DSN MySQL.
func NormalizeDSN(rawDSN string) (string, error) {
	cfg, err := gomysql.ParseDSN(strings.TrimSpace(rawDSN))
	if err != nil {
		return "", fmt.Errorf("invalid mysql dsn: %w", err)
	}
	if cfg.DBName == "" {
		return "", errors.New("mysql dsn must specify a dedicated database name")
	}
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.MultiStatements = false
	return cfg.FormatDSN(), nil
}

func Open(rawDSN string, box *crypto.SecretBox) (*Store, error) {
	if box == nil {
		return nil, errors.New("secret box is required")
	}
	dsn, err := NormalizeDSN(rawDSN)
	if err != nil {
		return nil, err
	}

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("open mysql: %w", err)
	}

	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(15 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping mysql: %w", err)
	}

	s := &Store{db: db, box: box}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate(ctx context.Context) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS accounts (
			id VARCHAR(191) PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			provider VARCHAR(64) NOT NULL,
			from_address VARCHAR(255) NOT NULL,
			from_name VARCHAR(255) NOT NULL DEFAULT '',
			smtp_host VARCHAR(255) NOT NULL DEFAULT '',
			smtp_port INT NOT NULL DEFAULT 0,
			smtp_username VARCHAR(255) NOT NULL DEFAULT '',
			secret_enc TEXT NOT NULL,
			tls_mode VARCHAR(32) NOT NULL DEFAULT '',
			auth_mode VARCHAR(32) NOT NULL DEFAULT '',
			daily_quota INT NOT NULL DEFAULT 450,
			rate_limit_per_min INT NOT NULL DEFAULT 20,
			active TINYINT(1) NOT NULL DEFAULT 1,
			created_at DATETIME(6) NOT NULL,
			updated_at DATETIME(6) NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS api_keys (
			id VARCHAR(64) PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			key_hash CHAR(64) NOT NULL,
			allowed_accounts_json TEXT NOT NULL,
			active TINYINT(1) NOT NULL DEFAULT 1,
			created_at DATETIME(6) NOT NULL,
			UNIQUE KEY uq_api_keys_hash (key_hash)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS messages (
			id VARCHAR(64) PRIMARY KEY,
			api_key_id VARCHAR(64) NOT NULL,
			account_id VARCHAR(191) NOT NULL,
			idempotency_key VARCHAR(128) NOT NULL,
			payload_hash CHAR(64) NOT NULL,
			from_address VARCHAR(255) NOT NULL,
			recipients_json TEXT NOT NULL,
			subject VARCHAR(998) NOT NULL,
			status VARCHAR(32) NOT NULL,
			attempt_count INT NOT NULL DEFAULT 0,
			max_attempts INT NOT NULL DEFAULT 5,
			next_attempt_at DATETIME(6) NULL,
			provider_message_id VARCHAR(255) NOT NULL DEFAULT '',
			smtp_code INT NOT NULL DEFAULT 0,
			error_message TEXT NOT NULL,
			created_at DATETIME(6) NOT NULL,
			updated_at DATETIME(6) NOT NULL,
			UNIQUE KEY uq_messages_idem (api_key_id, idempotency_key),
			KEY idx_messages_account_created (account_id, created_at),
			KEY idx_messages_status_next (status, next_attempt_at),
			KEY idx_messages_provider_id (provider_message_id(191))
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS message_payloads (
			message_id VARCHAR(64) PRIMARY KEY,
			payload_enc MEDIUMTEXT NOT NULL,
			created_at DATETIME(6) NOT NULL,
			CONSTRAINT fk_payload_message FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS suppressions (
			email VARCHAR(191) PRIMARY KEY,
			reason TEXT NOT NULL,
			smtp_code INT NOT NULL DEFAULT 0,
			source_message_id VARCHAR(64) NOT NULL DEFAULT '',
			created_at DATETIME(6) NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS webhooks (
			id VARCHAR(64) PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			url VARCHAR(1024) NOT NULL,
			secret_enc TEXT NOT NULL,
			events_json TEXT NOT NULL,
			active TINYINT(1) NOT NULL DEFAULT 1,
			created_at DATETIME(6) NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS webhook_deliveries (
			id VARCHAR(64) PRIMARY KEY,
			webhook_id VARCHAR(64) NOT NULL,
			event_type VARCHAR(64) NOT NULL,
			payload_json MEDIUMTEXT NOT NULL,
			status VARCHAR(32) NOT NULL,
			attempt_count INT NOT NULL DEFAULT 0,
			max_attempts INT NOT NULL DEFAULT 5,
			next_attempt_at DATETIME(6) NULL,
			last_http_code INT NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL,
			created_at DATETIME(6) NOT NULL,
			updated_at DATETIME(6) NOT NULL,
			KEY idx_webhook_deliveries_due (status, next_attempt_at),
			CONSTRAINT fk_delivery_webhook FOREIGN KEY (webhook_id) REFERENCES webhooks(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	}

	for _, stmt := range statements {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("mysql migration failed: %w", err)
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
	now := time.Now().UTC()
	created := now
	if !acc.CreatedAt.IsZero() {
		created = acc.CreatedAt.UTC()
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO accounts (
	id, name, provider, from_address, from_name,
	smtp_host, smtp_port, smtp_username, secret_enc,
	tls_mode, auth_mode, daily_quota, rate_limit_per_min,
	active, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
	name = VALUES(name),
	provider = VALUES(provider),
	from_address = VALUES(from_address),
	from_name = VALUES(from_name),
	smtp_host = VALUES(smtp_host),
	smtp_port = VALUES(smtp_port),
	smtp_username = VALUES(smtp_username),
	secret_enc = IF(VALUES(secret_enc) = '', secret_enc, VALUES(secret_enc)),
	tls_mode = VALUES(tls_mode),
	auth_mode = VALUES(auth_mode),
	daily_quota = VALUES(daily_quota),
	rate_limit_per_min = VALUES(rate_limit_per_min),
	active = VALUES(active),
	updated_at = VALUES(updated_at)`,
		acc.ID, acc.Name, string(acc.Provider), acc.FromAddress, acc.FromName,
		acc.SMTPHost, acc.SMTPPort, acc.SMTPUsername, secretEnc,
		string(acc.TLSMode), string(acc.AuthMode), acc.DailyQuota, acc.RateLimitPerMin,
		boolToInt(acc.Active), created, now,
	)
	return err
}

func (s *Store) GetAccount(ctx context.Context, id string) (domain.Account, error) {
	return s.scanAccount(s.db.QueryRowContext(ctx, `
SELECT id, name, provider, from_address, from_name,
       smtp_host, smtp_port, smtp_username, secret_enc,
       tls_mode, auth_mode, daily_quota, rate_limit_per_min,
       active, created_at, updated_at
FROM accounts WHERE id = ?`, id), true)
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

	out := make([]domain.Account, 0)
	for rows.Next() {
		acc, err := s.scanAccount(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, acc)
	}
	return out, rows.Err()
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
	created := time.Now().UTC()
	if !key.CreatedAt.IsZero() {
		created = key.CreatedAt.UTC()
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO api_keys (id, name, key_hash, allowed_accounts_json, active, created_at)
VALUES (?, ?, ?, ?, ?, ?)`,
		key.ID, key.Name, key.KeyHash, string(allowedJSON), boolToInt(key.Active), created,
	)
	var myErr *gomysql.MySQLError
	if errors.As(err, &myErr) && myErr.Number == 1062 {
		return domain.ErrAlreadyExists
	}
	return err
}

func (s *Store) GetAPIKeyByHash(ctx context.Context, hash string) (domain.APIKey, error) {
	var k domain.APIKey
	var allowedJSON string
	var active int

	err := s.db.QueryRowContext(ctx, `
SELECT id, name, key_hash, allowed_accounts_json, active, created_at
FROM api_keys WHERE key_hash = ?`, hash).Scan(
		&k.ID, &k.Name, &k.KeyHash, &allowedJSON, &active, &k.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.APIKey{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.APIKey{}, err
	}
	_ = json.Unmarshal([]byte(allowedJSON), &k.AllowedAccounts)
	k.Active = active == 1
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

	out := make([]domain.APIKey, 0)
	for rows.Next() {
		var k domain.APIKey
		var allowedJSON string
		var active int
		if err := rows.Scan(&k.ID, &k.Name, &k.KeyHash, &allowedJSON, &active, &k.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(allowedJSON), &k.AllowedAccounts)
		k.Active = active == 1
		out = append(out, k)
	}
	return out, rows.Err()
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
	rec.CreatedAt = now
	rec.UpdatedAt = now
	if rec.MaxAttempts <= 0 {
		rec.MaxAttempts = 5
	}

	var nextAttempt any
	if rec.NextAttemptAt != nil {
		nextAttempt = rec.NextAttemptAt.UTC()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.MessageRecord{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
INSERT IGNORE INTO messages (
	id, api_key_id, account_id, idempotency_key, payload_hash,
	from_address, recipients_json, subject, status,
	attempt_count, max_attempts, next_attempt_at,
	provider_message_id, smtp_code, error_message, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, '', ?, ?)`,
		rec.ID, rec.APIKeyID, rec.AccountID, rec.IdempotencyKey, rec.PayloadHash,
		rec.FromAddress, string(recipientsJSON), rec.Subject, string(rec.Status),
		rec.AttemptCount, rec.MaxAttempts, nextAttempt, now, now,
	)
	if err != nil {
		return domain.MessageRecord{}, false, err
	}

	inserted, _ := res.RowsAffected()
	if inserted == 1 {
		if payloadEnc != "" {
			if _, err := tx.ExecContext(ctx, `
INSERT INTO message_payloads (message_id, payload_enc, created_at) VALUES (?, ?, ?)`,
				rec.ID, payloadEnc, now,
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
	_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = ?,
    next_attempt_at = NULL,
    provider_message_id = IF(? = '', provider_message_id, ?),
    smtp_code = IF(? = 0, smtp_code, ?),
    error_message = ?,
    updated_at = ?
WHERE id = ?`,
		string(status), providerMsgID, providerMsgID, smtpCode, smtpCode, errMsg, time.Now().UTC(), id,
	)
	return err
}

func (s *Store) ScheduleMessageRetry(ctx context.Context, id string, attemptCount int, nextAttemptAt time.Time, smtpCode int, errMsg string) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = ?, attempt_count = ?, next_attempt_at = ?, smtp_code = ?, error_message = ?, updated_at = ?
WHERE id = ?`,
		string(domain.StatusRetryScheduled), attemptCount, nextAttemptAt.UTC(), smtpCode, errMsg, time.Now().UTC(), id,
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

func (s *Store) RecoverProcessingMessages(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = ?,
    next_attempt_at = NULL,
    error_message = 'gateway restarted while submission was in flight; outcome unknown',
    updated_at = ?
WHERE status = ?`,
		string(domain.StatusSubmissionUnknown), time.Now().UTC(), string(domain.StatusProcessing),
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ClaimNextMessageJob memakai SELECT ... FOR UPDATE SKIP LOCKED (MySQL 8.0+ / MariaDB 10.6+)
// sehingga beberapa replika worker dapat mengambil antrean paralel tanpa bentrok.
func (s *Store) ClaimNextMessageJob(ctx context.Context, now time.Time) (*domain.QueuedMessageJob, error) {
	nowUTC := now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rec, err := scanMessageRow(tx.QueryRowContext(ctx, selectMessageCols+`
WHERE status IN ('queued', 'retry_scheduled')
  AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
ORDER BY created_at ASC
LIMIT 1
FOR UPDATE SKIP LOCKED`, nowUTC))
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
			string(domain.StatusDeadLetter), nowUTC, rec.ID)
		_ = tx.Commit()
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	rec.AttemptCount++
	rec.Status = domain.StatusProcessing
	if _, err := tx.ExecContext(ctx, `
UPDATE messages SET status = ?, attempt_count = ?, next_attempt_at = NULL, updated_at = ? WHERE id = ?`,
		string(domain.StatusProcessing), rec.AttemptCount, nowUTC, rec.ID,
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
		accountID, since.UTC(),
	).Scan(&count)
	return count, err
}

func (s *Store) GetAccountStats(ctx context.Context, account domain.Account, since time.Time) (domain.AccountStats, error) {
	sent, err := s.CountAccountSentSince(ctx, account.ID, since)
	if err != nil {
		return domain.AccountStats{}, err
	}

	var lastAccepted sql.NullTime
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
		t := lastAccepted.Time.UTC()
		stats.LastAcceptedAt = &t
	}
	return stats, nil
}

func (s *Store) AddSuppression(ctx context.Context, sup domain.Suppression) error {
	email := strings.ToLower(strings.TrimSpace(sup.Email))
	if email == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO suppressions (email, reason, smtp_code, source_message_id, created_at)
VALUES (?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
	reason = VALUES(reason),
	smtp_code = VALUES(smtp_code),
	source_message_id = VALUES(source_message_id)`,
		email, sup.Reason, sup.SMTPCode, sup.SourceMessageID, time.Now().UTC(),
	)
	return err
}

func (s *Store) IsSuppressed(ctx context.Context, email string) (bool, domain.Suppression, error) {
	var sup domain.Suppression
	err := s.db.QueryRowContext(ctx, `
SELECT email, reason, smtp_code, source_message_id, created_at
FROM suppressions WHERE email = ?`, strings.ToLower(strings.TrimSpace(email))).Scan(
		&sup.Email, &sup.Reason, &sup.SMTPCode, &sup.SourceMessageID, &sup.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return false, domain.Suppression{}, nil
	}
	if err != nil {
		return false, domain.Suppression{}, err
	}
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
		if err := rows.Scan(&sup.Email, &sup.Reason, &sup.SMTPCode, &sup.SourceMessageID, &sup.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, sup)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSuppression(ctx context.Context, email string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM suppressions WHERE email = ?`, strings.ToLower(strings.TrimSpace(email)))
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
	_, err = s.db.ExecContext(ctx, `
INSERT INTO webhooks (id, name, url, secret_enc, events_json, active, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
		hook.ID, hook.Name, hook.URL, secretEnc, string(eventsJSON), boolToInt(hook.Active), time.Now().UTC(),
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
	now := time.Now().UTC()
	if d.MaxAttempts <= 0 {
		d.MaxAttempts = 5
	}
	if d.Status == "" {
		d.Status = "pending"
	}
	var nextAttempt any = now
	if d.NextAttemptAt != nil {
		nextAttempt = d.NextAttemptAt.UTC()
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO webhook_deliveries (
	id, webhook_id, event_type, payload_json, status,
	attempt_count, max_attempts, next_attempt_at,
	last_http_code, last_error, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?)`,
		d.ID, d.WebhookID, d.EventType, d.PayloadJSON, d.Status,
		d.AttemptCount, d.MaxAttempts, nextAttempt, now, now,
	)
	return err
}

func (s *Store) ClaimNextWebhookDelivery(ctx context.Context, now time.Time) (*domain.WebhookDelivery, error) {
	nowUTC := now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var d domain.WebhookDelivery
	var nextAttempt sql.NullTime
	err = tx.QueryRowContext(ctx, `
SELECT id, webhook_id, event_type, payload_json, status,
       attempt_count, max_attempts, next_attempt_at,
       last_http_code, last_error, created_at, updated_at
FROM webhook_deliveries
WHERE status = 'pending'
  AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
ORDER BY created_at ASC
LIMIT 1
FOR UPDATE SKIP LOCKED`, nowUTC).Scan(
		&d.ID, &d.WebhookID, &d.EventType, &d.PayloadJSON, &d.Status,
		&d.AttemptCount, &d.MaxAttempts, &nextAttempt,
		&d.LastHTTPCode, &d.LastError, &d.CreatedAt, &d.UpdatedAt,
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
		d.AttemptCount, nowUTC, d.ID,
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if nextAttempt.Valid {
		t := nextAttempt.Time.UTC()
		d.NextAttemptAt = &t
	}
	return &d, nil
}

func (s *Store) UpdateWebhookDelivery(ctx context.Context, id string, status string, attemptCount int, nextAttemptAt *time.Time, httpCode int, lastErr string) error {
	var nextVal any
	if nextAttemptAt != nil {
		nextVal = nextAttemptAt.UTC()
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE webhook_deliveries
SET status = ?, attempt_count = ?, next_attempt_at = ?, last_http_code = ?, last_error = ?, updated_at = ?
WHERE id = ?`,
		status, attemptCount, nextVal, httpCode, lastErr, time.Now().UTC(), id,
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
	var provider, secretEnc, tlsMode, authMode string
	var active int

	err := row.Scan(
		&acc.ID, &acc.Name, &provider, &acc.FromAddress, &acc.FromName,
		&acc.SMTPHost, &acc.SMTPPort, &acc.SMTPUsername, &secretEnc,
		&tlsMode, &authMode, &acc.DailyQuota, &acc.RateLimitPerMin,
		&active, &acc.CreatedAt, &acc.UpdatedAt,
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
	var secretEnc, eventsJSON string
	var active int

	err := row.Scan(&h.ID, &h.Name, &h.URL, &secretEnc, &eventsJSON, &active, &h.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Webhook{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.Webhook{}, err
	}
	_ = json.Unmarshal([]byte(eventsJSON), &h.Events)
	h.Active = active == 1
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
	var recipientsJSON, status string
	var nextAttempt sql.NullTime

	err := row.Scan(
		&rec.ID, &rec.APIKeyID, &rec.AccountID, &rec.IdempotencyKey, &rec.PayloadHash,
		&rec.FromAddress, &recipientsJSON, &rec.Subject, &status,
		&rec.AttemptCount, &rec.MaxAttempts, &nextAttempt,
		&rec.ProviderMessageID, &rec.SMTPCode, &rec.ErrorMessage, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.MessageRecord{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.MessageRecord{}, err
	}
	_ = json.Unmarshal([]byte(recipientsJSON), &rec.Recipients)
	rec.Status = domain.SubmissionStatus(status)
	if nextAttempt.Valid {
		t := nextAttempt.Time.UTC()
		rec.NextAttemptAt = &t
	}
	return rec, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
