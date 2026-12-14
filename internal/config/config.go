package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr               string
	DBDriver                 string
	SQLitePath               string
	MySQLDSN                 string
	MasterKey                []byte
	AdminAPIKey              string
	BootstrapAppKey          string
	BootstrapAppKeyName      string
	AllowInsecureSMTP        bool
	AllowPrivateWebhooks     bool
	ForceIPv4                bool
	SMTPTimeout              time.Duration
	WebhookTimeout           time.Duration
	WorkerPollInterval       time.Duration
	MaxRetryAttempts         int
	MaxAttachmentBytes       int64
	MaxTotalAttachmentsBytes int64
	MaxRecipientsPerMessage  int
}

func LoadFromEnv() (Config, error) {
	cfg := Config{
		ListenAddr:               envOrDefault("LISTEN_ADDR", "127.0.0.1:8085"),
		DBDriver:                 strings.ToLower(envOrDefault("DB_DRIVER", "sqlite")),
		SQLitePath:               envOrDefault("SQLITE_PATH", "./data/gateway.db"),
		MySQLDSN:                 strings.TrimSpace(os.Getenv("MYSQL_DSN")),
		AdminAPIKey:              strings.TrimSpace(os.Getenv("ADMIN_API_KEY")),
		BootstrapAppKey:          strings.TrimSpace(os.Getenv("BOOTSTRAP_APP_KEY")),
		BootstrapAppKeyName:      envOrDefault("BOOTSTRAP_APP_KEY_NAME", "default-app"),
		AllowInsecureSMTP:        envBool("ALLOW_INSECURE_SMTP", false),
		AllowPrivateWebhooks:     envBool("ALLOW_PRIVATE_WEBHOOKS", false),
		ForceIPv4:                envBool("FORCE_IPV4", true),
		SMTPTimeout:              time.Duration(envInt("SMTP_TIMEOUT_SECONDS", 20)) * time.Second,
		WebhookTimeout:           time.Duration(envInt("WEBHOOK_TIMEOUT_SECONDS", 10)) * time.Second,
		WorkerPollInterval:       time.Duration(envInt("WORKER_POLL_INTERVAL_MS", 1000)) * time.Millisecond,
		MaxRetryAttempts:         envInt("MAX_RETRY_ATTEMPTS", 5),
		MaxAttachmentBytes:       envInt64("MAX_ATTACHMENT_BYTES", 10*1024*1024),
		MaxTotalAttachmentsBytes: envInt64("MAX_TOTAL_ATTACHMENTS_BYTES", 15*1024*1024),
		MaxRecipientsPerMessage:  envInt("MAX_RECIPIENTS_PER_MESSAGE", 50),
	}

	rawKey := strings.TrimSpace(os.Getenv("MASTER_KEY"))
	if rawKey == "" {
		return Config{}, errors.New("MASTER_KEY is required (32-byte key in hex or base64)")
	}
	masterKey, err := DecodeMasterKey(rawKey)
	if err != nil {
		return Config{}, fmt.Errorf("invalid MASTER_KEY: %w", err)
	}
	cfg.MasterKey = masterKey

	if len(cfg.AdminAPIKey) < 16 {
		return Config{}, errors.New("ADMIN_API_KEY is required and must be at least 16 characters")
	}

	switch cfg.DBDriver {
	case "sqlite":
	case "mysql":
		if cfg.MySQLDSN == "" {
			return Config{}, errors.New("MYSQL_DSN is required when DB_DRIVER=mysql")
		}
	default:
		return Config{}, fmt.Errorf("unsupported DB_DRIVER %q (supported: sqlite, mysql)", cfg.DBDriver)
	}

	return cfg, nil
}

// DecodeMasterKey menerima kunci 32-byte dalam format 64 karakter hex atau standard/raw base64.
func DecodeMasterKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("key must decode to exactly 32 bytes (64 hex chars or 32-byte base64)")
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(v)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func envInt64(key string, fallback int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(v, 10, 64)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}
