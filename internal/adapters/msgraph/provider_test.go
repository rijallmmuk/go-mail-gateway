package msgraph

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

func TestMSGraphSendClientCredentialsAnd202Accepted(t *testing.T) {
	var gotGrant, gotPath, gotAuth string
	var gotBody map[string]any

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotGrant = r.FormValue("grant_type")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "eyJ.graph.token",
			"expires_in":   3600,
		})
	})
	mux.HandleFunc("/users/sinata@instansi.go.id/sendMail", func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("request-id", "graph-req-777")
		w.WriteHeader(http.StatusAccepted)
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	secretJSON, _ := json.Marshal(SecretPayload{
		TenantID:     "tenant-1",
		ClientID:     "app-id",
		ClientSecret: "app-secret",
		TokenURL:     ts.URL + "/oauth2/v2.0/token",
		APIBaseURL:   ts.URL,
	})

	acc := domain.Account{
		ID:          "m365-utama",
		Provider:    domain.ProviderMSGraph,
		FromAddress: "sinata@instansi.go.id",
		Secret:      string(secretJSON),
	}

	p := NewProvider(5 * time.Second)
	res, err := p.Send(context.Background(), acc, domain.Message{
		To:       []string{"pic@industri.co.id"},
		Subject:  "Tes Microsoft Graph",
		HTMLBody: "<p>Halo M365</p>",
		Attachments: []domain.Attachment{
			{Filename: "lampiran.txt", ContentType: "text/plain", Data: []byte("OK")},
		},
	})
	if err != nil {
		t.Fatalf("MSGraph Send failed: %v", err)
	}
	if res.Status != domain.StatusProviderAccepted || res.SMTPCode != http.StatusAccepted || res.ProviderMessageID != "graph-req-777" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if gotGrant != "client_credentials" || gotAuth != "Bearer eyJ.graph.token" || !strings.HasSuffix(gotPath, "/sendMail") {
		t.Fatalf("unexpected oauth/request: grant=%q auth=%q path=%q", gotGrant, gotAuth, gotPath)
	}
	msgMap, _ := gotBody["message"].(map[string]any)
	atts, _ := msgMap["attachments"].([]any)
	if len(atts) != 1 {
		t.Fatalf("expected 1 graph attachment, got %+v", gotBody)
	}
}
