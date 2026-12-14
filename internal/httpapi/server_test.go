package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/sqlite"
	"github.com/rijallmmuk/go-mail-gateway/internal/crypto"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
	"github.com/rijallmmuk/go-mail-gateway/internal/ports"
	"github.com/rijallmmuk/go-mail-gateway/internal/service"
)

type fakeProvider struct {
	calls           int
	lastAttachments []domain.Attachment
}

func (f *fakeProvider) Name() string { return "smtp" }
func (f *fakeProvider) Capabilities() domain.ProviderCapabilities {
	return domain.ProviderCapabilities{SupportsAttachments: true}
}
func (f *fakeProvider) Send(_ context.Context, _ domain.Account, msg domain.Message) (domain.SubmissionResult, error) {
	f.calls++
	f.lastAttachments = msg.Attachments
	return domain.SubmissionResult{
		ProviderMessageID: "<ok@gateway.local>",
		Status:            domain.StatusSMTPAccepted,
		AcceptedAt:        time.Now().UTC(),
		SMTPCode:          250,
	}, nil
}

func newTestServer(t *testing.T) (*Server, *fakeProvider) {
	t.Helper()
	box, _ := crypto.NewSecretBox(bytes.Repeat([]byte{0x33}, 32))
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "http.db"), box)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fp := &fakeProvider{}
	gw := service.NewGateway(st, map[domain.ProviderType]ports.EmailProvider{
		domain.ProviderSMTP: fp,
	}, service.Limits{
		MaxAttachmentBytes:       1024,
		MaxTotalAttachmentsBytes: 2048,
		AllowInsecureSMTP:        true,
	})

	srv := NewServer(st, gw, "admin-secret-key-123456", 2048, 1024, nil)
	return srv, fp
}

func TestHTTPFlowAuthIdempotencyMultipartAndSecretRedaction(t *testing.T) {
	srv, fp := newTestServer(t)

	// 1. Health endpoint publik.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health = %d, want 200", rec.Code)
	}

	// 2. Tanpa admin key -> 401.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/accounts", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v1/accounts without admin key = %d, want 401", rec.Code)
	}

	// 3. Buat akun via admin endpoint -> secret tidak boleh muncul di response.
	accBody := `{"id":"bpom","name":"BPOM","from_address":"sinata@pom.go.id","smtp_host":"127.0.0.1","smtp_port":1025,"smtp_username":"sinata@pom.go.id","secret":"rahasia-sangat-penting","tls_mode":"none","auth_mode":"none"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/accounts", strings.NewReader(accBody))
	req.Header.Set("X-Admin-Key", "admin-secret-key-123456")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/accounts = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "rahasia-sangat-penting") {
		t.Fatalf("account response leaked secret: %s", rec.Body.String())
	}

	// 4. Buat API key khusus aplikasi.
	keyReq := httptest.NewRequest(http.MethodPost, "/v1/api-keys", strings.NewReader(`{"name":"sinata","allowed_accounts":["bpom"]}`))
	keyReq.Header.Set("X-Admin-Key", "admin-secret-key-123456")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, keyReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/api-keys = %d: %s", rec.Code, rec.Body.String())
	}
	var keyResp struct {
		APIKey string `json:"api_key"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &keyResp)
	if !strings.HasPrefix(keyResp.APIKey, "gmg_") {
		t.Fatalf("invalid generated api key: %+v", keyResp)
	}

	// 5. Kirim pesan tanpa Idempotency-Key -> 400.
	noIdem := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"account_id":"bpom","to":["u@example.org"],"subject":"Hi","text":"Body"}`))
	noIdem.Header.Set("Authorization", "Bearer "+keyResp.APIKey)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, noIdem)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing Idempotency-Key = %d, want 400", rec.Code)
	}

	// 6. Kirim multipart/form-data dengan lampiran + Idempotency-Key -> 200 OK.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("payload", `{"account_id":"bpom","to":["pic@industri.co.id"],"subject":"Surat CAPA","text":"Terlampir surat."}`)
	part, _ := mw.CreateFormFile("attachments", "surat.pdf")
	_, _ = io.WriteString(part, "%PDF-1.4 dummy")
	_ = mw.Close()

	sendReq := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(buf.Bytes()))
	sendReq.Header.Set("Authorization", "Bearer "+keyResp.APIKey)
	sendReq.Header.Set("Idempotency-Key", "capa-2026-001")
	sendReq.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, sendReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/messages multipart = %d: %s", rec.Code, rec.Body.String())
	}
	if fp.calls != 1 || len(fp.lastAttachments) != 1 || fp.lastAttachments[0].Filename != "surat.pdf" {
		t.Fatalf("unexpected provider invocation: calls=%d atts=%+v", fp.calls, fp.lastAttachments)
	}

	var sendResp service.SendResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &sendResp)
	if sendResp.Record.Status != domain.StatusSMTPAccepted || sendResp.Replayed {
		t.Fatalf("unexpected send response: %+v", sendResp)
	}

	// 7. Ambil status pesan via GET /v1/messages/{id}.
	getReq := httptest.NewRequest(http.MethodGet, "/v1/messages/"+sendResp.Record.ID, nil)
	getReq.Header.Set("X-API-Key", keyResp.APIKey)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/messages/{id} = %d: %s", rec.Code, rec.Body.String())
	}

	// 8. Lampiran melebihi batas (1024 byte) -> ditolak 400.
	var bigBuf bytes.Buffer
	bigMW := multipart.NewWriter(&bigBuf)
	_ = bigMW.WriteField("payload", `{"account_id":"bpom","to":["pic@industri.co.id"],"subject":"Besar","text":"Terlampir."}`)
	bigPart, _ := bigMW.CreateFormFile("attachments", "besar.bin")
	_, _ = bigPart.Write(bytes.Repeat([]byte("A"), 1500))
	_ = bigMW.Close()

	bigReq := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(bigBuf.Bytes()))
	bigReq.Header.Set("Authorization", "Bearer "+keyResp.APIKey)
	bigReq.Header.Set("Idempotency-Key", "capa-2026-big")
	bigReq.Header.Set("Content-Type", bigMW.FormDataContentType())
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, bigReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized attachment = %d, want 400: %s", rec.Code, rec.Body.String())
	}
}
