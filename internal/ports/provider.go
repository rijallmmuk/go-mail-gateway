package ports

import (
	"context"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

// EmailProvider adalah port pengiriman yang bebas protokol (SMTP, Gmail API, MS Graph, dsb.).
type EmailProvider interface {
	Name() string
	Send(ctx context.Context, account domain.Account, msg domain.Message) (domain.SubmissionResult, error)
	Verify(ctx context.Context, account domain.Account) domain.VerifyResult
	Capabilities() domain.ProviderCapabilities
}

// DeliveryEventSource memisahkan pengumpulan bukti delivery/bounce dari adapter pengiriman.
type DeliveryEventSource interface {
	Poll(ctx context.Context, cursor string) ([]domain.DeliveryEvent, string, error)
}
