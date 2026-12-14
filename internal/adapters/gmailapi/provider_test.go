package gmailapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

func TestGmailAPISendRefreshesTokenCachesAndEncodesRawMIME(t *testing.T) {
	tokenCalls := 0
	var gotAuth string
	var gotRawDecoded string

	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		tokenCalls++
		_ = r.ParseForm()
		if r.FormValue("grant_type") != "refresh_token" || r.FormValue("refresh_token") != "ref-123" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "ya29.test-token",
			"expires_in":   3600,
		})
	})
	mux.HandleFunc("/gmail/v1/users/me/messages/send", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		var payload struct {
			Raw string `json:"raw"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		raw, err := base64.RawURLEncoding.DecodeString(payload.Raw)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotRawDecoded = string(raw)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id":       "18f9abc123",
			"threadId": "18f9abc123",
		})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	secretJSON, _ := json.Marshal(SecretPayload{
		ClientID:     "cid",
		ClientSecret: "csec",
		RefreshToken: "ref-123",
		TokenURL:     ts.URL + "/token",
		APIBaseURL:   ts.URL,
	})

	acc := domain.Account{
		ID:          "gmail-api-1",
		Provider:    domain.ProviderGmailAPI,
		FromAddress: "notifikasi@example.com",
		Secret:      string(secretJSON),
	}

	p := NewProvider(5 * time.Second)
	msg := domain.Message{
		To:       []string{"pic@industri.co.id"},
		Subject:  "Tes Gmail API",
		TextBody: "Halo lewat port 443",
		Attachments: []domain.Attachment{
			{Filename: "bukti.txt", ContentType: "text/plain", Data: []byte("isi lampiran")},
		},
	}

	res1, err := p.Send(context.Background(), acc, msg)
	if err != nil {
		t.Fatalf("first send failed: %v", err)
	}
	if res1.Status != domain.StatusProviderAccepted || res1.ProviderMessageID != "18f9abc123" {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	if gotAuth != "Bearer ya29.test-token" || !strings.Contains(gotRawDecoded, `filename="bukti.txt"`) {
		t.Fatalf("unexpected auth/mime: auth=%q mime=%s", gotAuth, gotRawDecoded)
	}

	// Pengiriman kedua harus memakai cache access_token (tokenCalls tetap 1).
	if _, err := p.Send(context.Background(), acc, msg); err != nil {
		t.Fatalf("second send failed: %v", err)
	}
	if tokenCalls != 1 {
		t.Fatalf("expected token cache hit (1 call), got %d", tokenCalls)
	}
}
