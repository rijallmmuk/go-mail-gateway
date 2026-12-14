package mysql

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/rijallmmuk/go-mail-gateway/internal/crypto"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
	"github.com/rijallmmuk/go-mail-gateway/internal/ports"
)

// Pastikan *Store memenuhi kontrak ports.Store secara kompilasi.
var _ ports.Store = (*Store)(nil)

func TestNormalizeDSNEnforcesUTCParseTimeAndDisablesMultiStatements(t *testing.T) {
	dsn, err := NormalizeDSN("mailgw:rahasia@tcp(127.0.0.1:3306)/go_mail_gateway?multiStatements=true")
	if err != nil {
		t.Fatalf("NormalizeDSN failed: %v", err)
	}
	if !strings.Contains(dsn, "parseTime=true") {
		t.Fatalf("expected parseTime=true in normalized dsn, got %q", dsn)
	}
	if strings.Contains(dsn, "multiStatements=true") {
		t.Fatalf("multiStatements must be disabled, got %q", dsn)
	}

	if _, err := NormalizeDSN("mailgw:rahasia@tcp(127.0.0.1:3306)/"); err == nil {
		t.Fatal("expected error when database name is missing")
	}
}

func TestMySQLStoreLiveWhenConfigured(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_MYSQL_DSN"))
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set; skipping live MySQL integration test")
	}

	box, _ := crypto.NewSecretBox(bytes.Repeat([]byte{0x55}, 32))
	st, err := Open(dsn, box)
	if err != nil {
		t.Fatalf("Open MySQL: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping MySQL: %v", err)
	}
	if err := st.UpsertAccount(ctx, domain.Account{
		ID:          "mysql-smoke",
		Name:        "Smoke",
		Provider:    domain.ProviderSMTP,
		FromAddress: "smoke@example.com",
		SMTPHost:    "127.0.0.1",
		SMTPPort:    1025,
		Secret:      "rahasia-mysql",
		TLSMode:     domain.TLSModeNone,
		AuthMode:    domain.AuthModeNone,
		Active:      true,
	}); err != nil {
		t.Fatalf("UpsertAccount: %v", err)
	}
	_ = st.DeleteAccount(ctx, "mysql-smoke")
}
