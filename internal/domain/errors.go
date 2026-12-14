package domain

import "errors"

var (
	ErrNotFound          = errors.New("resource not found")
	ErrAlreadyExists     = errors.New("resource already exists")
	ErrUnauthorized      = errors.New("unauthorized")
	ErrForbidden         = errors.New("forbidden")
	ErrValidation        = errors.New("validation failed")
	ErrInvalidFrom       = errors.New("from address does not match account sender")
	ErrIdempotencyClash  = errors.New("idempotency key reused with different payload")
	ErrRateLimited       = errors.New("per-minute account rate limit exceeded")
	ErrQuotaExceeded     = errors.New("daily account sending quota exceeded")
	ErrInsecureForbidden = errors.New("unencrypted smtp is disabled; set ALLOW_INSECURE_SMTP=true for local development")
	ErrSuppressed        = errors.New("recipient address is in suppression list due to previous hard bounce")
	ErrUnsafeWebhookURL  = errors.New("webhook url blocked by anti-ssrf policy")
)
