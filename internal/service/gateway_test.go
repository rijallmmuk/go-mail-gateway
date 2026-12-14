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
func (s *stubProvider) Verify(_ context.Context, _ domain.Account) domain.VerifyResult {
	return domain.VerifyResult{OK: true, CheckedAt: time.Now().UTC()}
}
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
	}, nil, Limits{AllowInsecureSMTP: true, MaxRetryAttempts: 2})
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
	if _, err := gw.SendMessage(ctx, key, "idem-bad-from", badFrom, false); !errors.Is(err, domain.ErrInvalidFrom) {
		t.Fatalf("expected ErrInvalidFrom, got %v", err)
	}

	// 2. Pengiriman pertama sukses -> smtp_accepted.
	r1, err := gw.SendMessage(ctx, key, "idem-1", msg, false)
	if err != nil || r1.Replayed || r1.Record.Status != domain.StatusSMTPAccepted || prov.calls != 1 {
		t.Fatalf("first send failed: r=%+v calls=%d err=%v", r1, prov.calls, err)
	}

	// 3. Replay Idempotency-Key yang sama -> mengembalikan record lama tanpa memanggil provider lagi.
	r2, err := gw.SendMessage(ctx, key, "idem-1", msg, false)
	if err != nil || !r2.Replayed || r2.Record.ID != r1.Record.ID || prov.calls != 1 {
		t.Fatalf("idempotent replay failed: r=%+v calls=%d err=%v", r2, prov.calls, err)
	}

	// 4. Kunci idempotency sama tapi isi berbeda -> ErrIdempotencyClash.
	diffMsg := msg
	diffMsg.Subject = "Subjek Berbeda"
	if _, err := gw.SendMessage(ctx, key, "idem-1", diffMsg, false); !errors.Is(err, domain.ErrIdempotencyClash) {
		t.Fatalf("expected ErrIdempotencyClash, got %v", err)
	}

	// 5. Kirim kedua sukses (mencapai daily quota 2).
	if _, err := gw.SendMessage(ctx, key, "idem-2", msg, false); err != nil {
		t.Fatalf("second send failed: %v", err)
	}

	// 6. Kirim ketiga terblokir daily quota.
	if _, err := gw.SendMessage(ctx, key, "idem-3", msg, false); !errors.Is(err, domain.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}
	if prov.calls != 2 {
		t.Fatalf("provider should only be called twice, got %d", prov.calls)
	}
}

func TestWorkerAsyncRetryDLQHardBounceSuppressionAndUnknownNoRetry(t *testing.T) {
	prov := &stubProvider{
		res: domain.SubmissionResult{
			Status:    domain.StatusSMTPRejected,
			SMTPCode:  421,
			Temporary: true,
		},
		err: errors.New("421 temporary failure"),
	}
	gw, st := newTestGateway(t, prov)
	worker := NewWorker(gw, nil, time.Second, nil)
	ctx := context.Background()

	_, _ = gw.UpsertAccount(ctx, domain.Account{
		ID:              "utama",
		Name:            "Akun Utama",
		FromAddress:     "resmi@pom.go.id",
		SMTPHost:        "127.0.0.1",
		SMTPPort:        1025,
		TLSMode:         domain.TLSModeNone,
		AuthMode:        domain.AuthModeNone,
		DailyQuota:      100,
		RateLimitPerMin: 100,
		Active:          true,
	})
	key := domain.APIKey{ID: "app-1", Name: "App", AllowedAccounts: []string{"*"}, Active: true}

	// 1. Async enqueue -> attempt 1 gagal 421 -> retry_scheduled.
	queued, err := gw.SendMessage(ctx, key, "async-421", domain.Message{
		AccountID: "utama",
		To:        []string{"temp@example.org"},
		Subject:   "Tes Retry",
		TextBody:  "Isi",
	}, true)
	if err != nil || queued.Record.Status != domain.StatusQueued {
		t.Fatalf("expected queued, got %+v err=%v", queued, err)
	}

	if did, err := worker.ProcessNextMessage(ctx); err != nil || !did {
		t.Fatalf("ProcessNextMessage 1 failed: did=%v err=%v", did, err)
	}
	after1, _ := st.GetMessage(ctx, queued.Record.ID, key.ID)
	if after1.Status != domain.StatusRetryScheduled || after1.AttemptCount != 1 {
		t.Fatalf("expected retry_scheduled attempt=1, got %+v", after1)
	}

	// Paksa jadwal retry jatuh tempo sekarang -> attempt 2 mencapai MaxAttempts (2) -> dead_letter.
	_ = st.ScheduleMessageRetry(ctx, queued.Record.ID, 1, time.Now().UTC().Add(-time.Second), 421, "retry now")
	if did, err := worker.ProcessNextMessage(ctx); err != nil || !did {
		t.Fatalf("ProcessNextMessage 2 failed: did=%v err=%v", did, err)
	}
	after2, _ := st.GetMessage(ctx, queued.Record.ID, key.ID)
	if after2.Status != domain.StatusDeadLetter || after2.AttemptCount != 2 {
		t.Fatalf("expected dead_letter attempt=2, got %+v", after2)
	}

	// 2. submission_unknown tidak boleh diulang (langsung terminal).
	prov.res = domain.SubmissionResult{Status: domain.StatusSubmissionUnknown, Temporary: true}
	prov.err = errors.New("eof after data")
	ambig, _ := gw.SendMessage(ctx, key, "async-unknown", domain.Message{
		AccountID: "utama",
		To:        []string{"ambig@example.org"},
		Subject:   "Tes Ambigu",
		TextBody:  "Isi",
	}, true)
	_, _ = worker.ProcessNextMessage(ctx)
	afterAmbig, _ := st.GetMessage(ctx, ambig.Record.ID, key.ID)
	if afterAmbig.Status != domain.StatusSubmissionUnknown || afterAmbig.NextAttemptAt != nil {
		t.Fatalf("expected terminal submission_unknown, got %+v", afterAmbig)
	}

	// 3. Hard bounce 550 penerima tunggal -> masuk suppression list -> pengiriman berikutnya ditolak ErrSuppressed.
	prov.res = domain.SubmissionResult{Status: domain.StatusSMTPRejected, SMTPCode: 550, Temporary: false}
	prov.err = errors.New("550 5.1.1 user unknown")
	_, _ = gw.SendMessage(ctx, key, "sync-550", domain.Message{
		AccountID: "utama",
		To:        []string{"mati@example.org"},
		Subject:   "Tes 550",
		TextBody:  "Isi",
	}, false)

	if _, err := gw.SendMessage(ctx, key, "sync-550-again", domain.Message{
		AccountID: "utama",
		To:        []string{"mati@example.org"},
		Subject:   "Tes 550 lagi",
		TextBody:  "Isi",
	}, false); !errors.Is(err, domain.ErrSuppressed) {
		t.Fatalf("expected ErrSuppressed on previously hard-bounced address, got %v", err)
	}
}

func TestQuota550RetryAfterRecovery(t *testing.T) {
	p := &stubProvider{res: domain.SubmissionResult{Status: domain.StatusSMTPRejected, SMTPCode: 550, Category: domain.ErrCatQuotaExceeded}, err: errors.New("550 5.4.5 Daily user sending limit exceeded")}
	gw, _ := newTestGateway(t, p)
	ctx := context.Background()
	_, err := gw.UpsertAccount(ctx, domain.Account{ID: "utama", Name: "Test", FromAddress: "mail@example.org", SMTPHost: "localhost", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	key := domain.APIKey{ID: "test", AllowedAccounts: []string{"utama"}, Active: true}
	msg := domain.Message{AccountID: "utama", To: []string{"pic@example.org"}, Subject: "Test", TextBody: "Test", ReplyTo: "a@example.org, b@example.org"}
	first, err := gw.SendMessage(ctx, key, "sinata-log-1-utama", msg, false)
	if err != nil || first.Record.Status != domain.StatusSMTPRejected {
		t.Fatal(first, err)
	}
	p.err = nil
	p.res = domain.SubmissionResult{Status: domain.StatusSMTPAccepted, SMTPCode: 250}
	for i := 0; i < 2; i++ {
		r, err := gw.SendMessage(ctx, key, "sinata-log-1-utama-r1", msg, false)
		if err != nil || r.Record.Status != domain.StatusSMTPAccepted || r.Replayed != (i == 1) || p.calls != 2 {
			t.Fatal(r, err, p.calls)
		}
	}
}
