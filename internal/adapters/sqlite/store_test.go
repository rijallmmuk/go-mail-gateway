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

	// Pastikan nilai mentah di SQLite BUKAN plaintext.
	var rawEnc string
	if err := st.db.QueryRow(`SELECT secret_enc FROM accounts WHERE id = ?`, acc.ID).Scan(&rawEnc); err != nil {
		t.Fatalf("raw query: %v", err)
	}
	if rawEnc == acc.Secret || rawEnc == "" {
		t.Fatalf("expected encrypted secret in sqlite, got %q", rawEnc)
	}

	got, err := st.GetAccount(ctx, acc.ID)
	if err != nil {
		t.Fatalf("GetAccount: %v", err)
	}
	if got.Secret != acc.Secret {
		t.Fatalf("secret mismatch: got %q", got.Secret)
	}

	// ListAccounts tidak mendekripsi secret.
	list, err := st.ListAccounts(ctx)
	if err != nil || len(list) != 1 || list[0].Secret != "" {
		t.Fatalf("ListAccounts should not expose secret: %+v, err=%v", list, err)
	}

	// 2. Uji idempotency: payload identik -> replay; payload beda -> ErrIdempotencyClash.
	rec := domain.MessageRecord{
		ID:             "msg-1",
		APIKeyID:       "key-1",
		AccountID:      "gmail-utama",
		IdempotencyKey: "idem-001",
		PayloadHash:    "hash-A",
		FromAddress:    "noreply@example.com",
		Recipients:     []string{"user@example.org"},
		Subject:        "Tes",
		Status:         domain.StatusProcessing,
	}
	res1, created1, err := st.ReserveMessage(ctx, rec)
	if err != nil || !created1 || res1.ID != "msg-1" {
		t.Fatalf("first ReserveMessage failed: res=%+v created=%v err=%v", res1, created1, err)
	}

	recDup := rec
	recDup.ID = "msg-2"
	res2, created2, err := st.ReserveMessage(ctx, recDup)
	if err != nil || created2 || res2.ID != "msg-1" {
		t.Fatalf("replay ReserveMessage failed: res=%+v created=%v err=%v", res2, created2, err)
	}

	recClash := rec
	recClash.ID = "msg-3"
	recClash.PayloadHash = "hash-B"
	if _, _, err := st.ReserveMessage(ctx, recClash); !errors.Is(err, domain.ErrIdempotencyClash) {
		t.Fatalf("expected ErrIdempotencyClash, got %v", err)
	}

	// 3. Hitung kuota harian.
	if err := st.UpdateMessageResult(ctx, "msg-1", domain.StatusSMTPAccepted, "<id@example>", 250, ""); err != nil {
		t.Fatalf("UpdateMessageResult: %v", err)
	}
	n, err := st.CountAccountSentSince(ctx, "gmail-utama", time.Now().UTC().Add(-time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("expected count=1, got %d (err=%v)", n, err)
	}
}
