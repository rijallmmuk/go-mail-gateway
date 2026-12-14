package sqlite

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/crypto"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

func TestStoreEncryptedAccountsAndIdempotency(t *testing.T) {
	box, err := crypto.NewSecretBox(bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("NewSecretBox: %v", err)
	}
	dbPath := filepath.Join(t.TempDir(), "gateway.db")
	st, err := Open(dbPath, box)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx := context.Background()

	// 1. Simpan akun dengan rahasia terenkripsi.
	acc := domain.Account{
		ID:              "gmail-utama",
		Name:            "Gmail Utama",
		Provider:        domain.ProviderSMTP,
		FromAddress:     "noreply@example.com",
		FromName:        "Layanan",
		SMTPHost:        "smtp.gmail.com",
		SMTPPort:        587,
		SMTPUsername:    "noreply@example.com",
		Secret:          "abcd efgh ijkl mnop",
		TLSMode:         domain.TLSModeStartTLS,
		AuthMode:        domain.AuthModePlain,
		DailyQuota:      450,
		RateLimitPerMin: 20,
		Active:          true,
	}
	if err := st.UpsertAccount(ctx, acc); err != nil {
		t.Fatalf("UpsertAccount: %v", err)
	}

	var rawEnc string
	if err := st.db.QueryRow(`SELECT secret_enc FROM accounts WHERE id = ?`, acc.ID).Scan(&rawEnc); err != nil {
		t.Fatalf("raw query: %v", err)
	}
	if rawEnc == acc.Secret || rawEnc == "" {
		t.Fatalf("expected encrypted secret in sqlite, got %q", rawEnc)
	}

	got, err := st.GetAccount(ctx, acc.ID)
	if err != nil || got.Secret != acc.Secret {
		t.Fatalf("GetAccount mismatch: got=%q err=%v", got.Secret, err)
	}

	list, err := st.ListAccounts(ctx)
	if err != nil || len(list) != 1 || list[0].Secret != "" {
		t.Fatalf("ListAccounts should not expose secret: %+v, err=%v", list, err)
	}

	// 2. Uji idempotency & penyimpanan outbox terenkripsi.
	payload := &domain.Message{
		AccountID: "gmail-utama",
		To:        []string{"user@example.org"},
		Subject:   "Tes Outbox",
		TextBody:  "Rahasia isi pesan",
	}
	rec := domain.MessageRecord{
		ID:             "msg-1",
		APIKeyID:       "key-1",
		AccountID:      "gmail-utama",
		IdempotencyKey: "idem-001",
		PayloadHash:    "hash-A",
		FromAddress:    "noreply@example.com",
		Recipients:     []string{"user@example.org"},
		Subject:        "Tes Outbox",
		Status:         domain.StatusQueued,
		MaxAttempts:    3,
	}
	res1, created1, err := st.ReserveMessage(ctx, rec, payload)
	if err != nil || !created1 || res1.ID != "msg-1" {
		t.Fatalf("first ReserveMessage failed: res=%+v created=%v err=%v", res1, created1, err)
	}

	// Replay identik.
	recDup := rec
	recDup.ID = "msg-2"
	res2, created2, err := st.ReserveMessage(ctx, recDup, payload)
	if err != nil || created2 || res2.ID != "msg-1" {
		t.Fatalf("replay ReserveMessage failed: res=%+v created=%v err=%v", res2, created2, err)
	}

	// Konflik hash.
	recClash := rec
	recClash.ID = "msg-3"
	recClash.PayloadHash = "hash-B"
	if _, _, err := st.ReserveMessage(ctx, recClash, payload); !errors.Is(err, domain.ErrIdempotencyClash) {
		t.Fatalf("expected ErrIdempotencyClash, got %v", err)
	}

	// 3. Claim outbox job -> status processing -> RecoverProcessingMessages -> submission_unknown.
	job, err := st.ClaimNextMessageJob(ctx, time.Now().UTC())
	if err != nil || job == nil || job.Record.ID != "msg-1" || job.Payload.TextBody != "Rahasia isi pesan" {
		t.Fatalf("ClaimNextMessageJob failed: job=%+v err=%v", job, err)
	}
	recovered, err := st.RecoverProcessingMessages(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverProcessingMessages = %d, err=%v", recovered, err)
	}
	afterCrash, _ := st.GetMessage(ctx, "msg-1", "key-1")
	if afterCrash.Status != domain.StatusSubmissionUnknown {
		t.Fatalf("expected submission_unknown after crash recovery, got %s", afterCrash.Status)
	}

	// 4. Suppression list.
	if err := st.AddSuppression(ctx, domain.Suppression{Email: "Bounce@Example.ORG", Reason: "550 5.1.1", SMTPCode: 550}); err != nil {
		t.Fatalf("AddSuppression: %v", err)
	}
	ok, sup, err := st.IsSuppressed(ctx, "bounce@example.org")
	if err != nil || !ok || sup.SMTPCode != 550 {
		t.Fatalf("IsSuppressed failed: ok=%v sup=%+v err=%v", ok, sup, err)
	}
	if err := st.DeleteSuppression(ctx, "bounce@example.org"); err != nil {
		t.Fatalf("DeleteSuppression: %v", err)
	}
}
