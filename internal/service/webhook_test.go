package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/sqlite"
	"github.com/rijallmmuk/go-mail-gateway/internal/crypto"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

func TestValidateWebhookURLBlocksSSRF(t *testing.T) {
	blocked := []string{
		"http://example.com/hook",
		"https://127.0.0.1/hook",
		"https://localhost/hook",
		"https://169.254.169.254/latest/meta-data/",
		"https://10.0.0.5/internal",
		"https://192.168.1.10/hook",
		"https://[::1]/hook",
	}
	for _, u := range blocked {
		if err := ValidateWebhookURL(u, false); !errors.Is(err, domain.ErrUnsafeWebhookURL) {
			t.Errorf("expected ErrUnsafeWebhookURL for %q, got %v", u, err)
		}
	}

	if err := ValidateWebhookURL("https://hooks.example.org/mail", false); err != nil {
		t.Fatalf("expected valid public https url, got %v", err)
	}
}

func TestWebhookDispatcherSignsHMACPayload(t *testing.T) {
	box, _ := crypto.NewSecretBox(bytes.Repeat([]byte{0x44}, 32))
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "wh.db"), box)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	var gotSig, gotTS, gotEvent string
	var gotBody []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Gateway-Signature")
		gotTS = r.Header.Get("X-Gateway-Timestamp")
		gotEvent = r.Header.Get("X-Gateway-Event")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	ctx := context.Background()
	secret := "whsec_rahasia_test"
	if err := st.CreateWebhook(ctx, domain.Webhook{
		ID:     "wh-1",
		Name:   "Test Hook",
		URL:    ts.URL,
		Secret: secret,
		Events: []string{"message.smtp_accepted"},
		Active: true,
	}); err != nil {
		t.Fatalf("CreateWebhook: %v", err)
	}

	disp := NewWebhookDispatcher(st, 0, true)
	if err := disp.EmitEvent(ctx, "message.smtp_accepted", map[string]string{"id": "msg-1"}); err != nil {
		t.Fatalf("EmitEvent: %v", err)
	}

	processed, err := disp.ProcessNextDelivery(ctx)
	if err != nil || !processed {
		t.Fatalf("ProcessNextDelivery: processed=%v err=%v", processed, err)
	}

	wantSig := "sha256=" + SignWebhookPayload(secret, gotTS, gotBody)
	if gotEvent != "message.smtp_accepted" || gotSig != wantSig {
		t.Fatalf("signature mismatch: event=%q got=%q want=%q", gotEvent, gotSig, wantSig)
	}
}
