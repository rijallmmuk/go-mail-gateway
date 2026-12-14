package domain

import "time"

type ProviderType string

const (
	ProviderSMTP     ProviderType = "smtp"
	ProviderGmailAPI ProviderType = "gmail_api"
	ProviderMSGraph  ProviderType = "ms_graph"
)

type TLSMode string

const (
	TLSModeStartTLS TLSMode = "starttls"
	TLSModeSSL      TLSMode = "ssl"
	TLSModeNone     TLSMode = "none"
)

type AuthMode string

const (
	AuthModeAuto    AuthMode = "auto"
	AuthModePlain   AuthMode = "plain"
	AuthModeLogin   AuthMode = "login"
	AuthModeXOAuth2 AuthMode = "xoauth2"
	AuthModeNone    AuthMode = "none"
)

// Account menyimpan konfigurasi satu akun pengirim secara terisolasi.
// Secret (App Password atau JSON OAuth2) dienkripsi di storage dan tidak pernah keluar di JSON API.
type Account struct {
	ID              string       `json:"id"`
	Name            string       `json:"name"`
	Provider        ProviderType `json:"provider"`
	FromAddress     string       `json:"from_address"`
	FromName        string       `json:"from_name"`
	SMTPHost        string       `json:"smtp_host,omitempty"`
	SMTPPort        int          `json:"smtp_port,omitempty"`
	SMTPUsername    string       `json:"smtp_username,omitempty"`
	Secret          string       `json:"-"`
	TLSMode         TLSMode      `json:"tls_mode,omitempty"`
	AuthMode        AuthMode     `json:"auth_mode,omitempty"`
	DailyQuota      int          `json:"daily_quota"`
	RateLimitPerMin int          `json:"rate_limit_per_min"`
	Active          bool         `json:"active"`
	CreatedAt       time.Time    `json:"created_at"`
	UpdatedAt       time.Time    `json:"updated_at"`
}

// APIKey mewakili klien/aplikasi pemanggil yang boleh mengirim email lewat gateway.
type APIKey struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	KeyHash         string    `json:"-"`
	AllowedAccounts []string  `json:"allowed_accounts"`
	Active          bool      `json:"active"`
	CreatedAt       time.Time `json:"created_at"`
}

func (k APIKey) AllowsAccount(accountID string) bool {
	if len(k.AllowedAccounts) == 0 {
		return true
	}
	for _, allowed := range k.AllowedAccounts {
		if allowed == "*" || allowed == accountID {
			return true
		}
	}
	return false
}
