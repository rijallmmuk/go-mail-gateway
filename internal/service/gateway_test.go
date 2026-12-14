package service

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/sqlite"
	"github.com/rijallmmuk/go-mail-gateway/internal/crypto"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
	"github.com/rijallmmuk/go-mail-gateway/internal/ports"
)

type stubProvider struct {
	calls int
	res   domain.SubmissionResult
	err   error
}

func (s *stubProvider) Name() string { return "smtp" }
func (s *stubProvider) Capabilities() domain.ProviderCapabilities {
	return domain.ProviderCapabilities{SupportsAttachments: true}
}
func (s *stubProvider) Send(_ context.Context, _ domain.Account, _ domain.Message) (domain.SubmissionResult, error) {
	s.calls++
	return s.res, s.err
}

func newTestGateway(t *testing.T, prov *stubProvider) (*Gateway, *sqlite.Store) {
	t.Helper()
	box, _ := crypto.NewSecretBox(bytes.Repeat([]byte{0x22}, 32))
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"), box)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	gw := NewGateway(st, map[domain.ProviderType]ports.EmailProvider{
		domain.ProviderSMTP: prov,
	}, Limits{AllowInsecureSMTP: true})
	return gw, st
}

func TestGatewayIdempotencyFromCheckRateLimitAndQuota(t *testing.T) {
	prov := &stubProvider{
		res: domain.SubmissionResult{
			ProviderMessageID: "<1@test.local>",
			Status:            domain.StatusSMTPAccepted,
			AcceptedAt:        time.Now().UTC(),
			SMTPCode:          250,
		},
	}
	gw, _ := newTestGateway(t, prov)
	ctx := context.Background()

	_, err := gw.UpsertAccount(ctx, domain.Account{
		ID:              "utama",
		Name:            "Akun Utama",
		FromAddress:     "resmi@pom.go.id",
		SMTPHost:        "127.0.0.1",
		SMTPPort:        1025,
		TLSMode:         domain.TLSModeNone,
		AuthMode:        domain.AuthModeNone,
		DailyQuota:      2,
		RateLimitPerMin: 2,
		Active:          true,
	})
	if err != nil {
		t.Fatalf("UpsertAccount: %v", err)
	}

	key := domain.APIKey{ID: "app-sinata", Name: "SINATA", AllowedAccounts: []string{"utama"}, Active: true}
	msg := domain.Message{
		AccountID: "utama",
		To:        []string{"pic@industri.co.id"},
		Subject:   "Notifikasi CAPA",
		TextBody:  "Isi pesan",
	}

	// 1. From tidak cocok dengan akun -> ditolak demi SPF/DMARC.
	badFrom := msg
	badFrom.From = "palsu@domainlain.com"
	if _, err := gw.SendMessage(ctx, key, "idem-bad-from", badFrom); !errors.Is(err, domain.ErrInvalidFrom) {
		t.Fatalf("expected ErrInvalidFrom, got %v", err)
	}

	// 2. Pengiriman pertama sukses -> smtp_accepted.
	r1, err := gw.SendMessage(ctx, key, "idem-1", msg)
	if err != nil || r1.Replayed || r1.Record.Status != domain.StatusSMTPAccepted || prov.calls != 1 {
		t.Fatalf("first send failed: r=%+v calls=%d err=%v", r1, prov.calls, err)
	}

	// 3. Replay Idempotency-Key yang sama -> mengembalikan record lama tanpa memanggil provider lagi.
	r2, err := gw.SendMessage(ctx, key, "idem-1", msg)
	if err != nil || !r2.Replayed || r2.Record.ID != r1.Record.ID || prov.calls != 1 {
		t.Fatalf("idempotent replay failed: r=%+v calls=%d err=%v", r2, prov.calls, err)
	}

	// 4. Kunci idempotency sama tapi isi berbeda -> ErrIdempotencyClash.
	diffMsg := msg
	diffMsg.Subject = "Subjek Berbeda"
	if _, err := gw.SendMessage(ctx, key, "idem-1", diffMsg); !errors.Is(err, domain.ErrIdempotencyClash) {
		t.Fatalf("expected ErrIdempotencyClash, got %v", err)
	}

	// 5. Kirim kedua sukses (mencapai daily quota 2).
	if _, err := gw.SendMessage(ctx, key, "idem-2", msg); err != nil {
		t.Fatalf("second send failed: %v", err)
	}

	// 6. Kirim ketiga terblokir daily quota.
	if _, err := gw.SendMessage(ctx, key, "idem-3", msg); !errors.Is(err, domain.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}
	if prov.calls != 2 {
		t.Fatalf("provider should only be called twice, got %d", prov.calls)
	}
}
