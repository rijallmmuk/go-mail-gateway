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
func (f *fakeProvider) Verify(_ context.Context, _ domain.Account) domain.VerifyResult {
	return domain.VerifyResult{OK: true, CheckedAt: time.Now().UTC()}
}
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

func newTestServer(t *testing.T) (*Server, *fakeProvider, *service.Worker) {
	t.Helper()
	box, _ := crypto.NewSecretBox(bytes.Repeat([]byte{0x33}, 32))
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "http.db"), box)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fp := &fakeProvider{}
	wh := service.NewWebhookDispatcher(st, 0, false)
	gw := service.NewGateway(st, map[domain.ProviderType]ports.EmailProvider{
		domain.ProviderSMTP: fp,
	}, wh, service.Limits{
		MaxAttachmentBytes:       1024,
		MaxTotalAttachmentsBytes: 2048,
		AllowInsecureSMTP:        true,
	})
	worker := service.NewWorker(gw, wh, time.Second, nil)

	srv := NewServer(st, gw, wh, "admin-secret-key-123456", 2048, 1024, nil)
	return srv, fp, worker
}

func TestHTTPFlowAuthIdempotencyMultipartAndSecretRedaction(t *testing.T) {
	srv, fp, worker := newTestServer(t)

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

	// 7. Ingest DSN bounce untuk pesan <ok@gateway.local> -> status berubah ke bounced + masuk suppression.
	rawDSN := "From: mailer-daemon@googlemail.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mx\r\n\r\nFinal-Recipient: rfc822; pic@industri.co.id\r\nAction: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 User unknown\r\n\r\n--b\r\nContent-Type: text/rfc822-headers\r\n\r\nMessage-ID: <ok@gateway.local>\r\n--b--\r\n"
	dsnReq := httptest.NewRequest(http.MethodPost, "/v1/events/dsn", strings.NewReader(rawDSN))
	dsnReq.Header.Set("X-Admin-Key", "admin-secret-key-123456")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, dsnReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"matched_events":1`) {
		t.Fatalf("POST /v1/events/dsn = %d: %s", rec.Code, rec.Body.String())
	}

	getReq := httptest.NewRequest(http.MethodGet, "/v1/messages/"+sendResp.Record.ID, nil)
	getReq.Header.Set("X-API-Key", keyResp.APIKey)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, getReq)
	if !strings.Contains(rec.Body.String(), `"status":"bounced"`) {
		t.Fatalf("expected bounced status after DSN ingest, got: %s", rec.Body.String())
	}

	// 8. Webhook SSRF ke 169.254.169.254 ditolak 422.
	whReq := httptest.NewRequest(http.MethodPost, "/v1/webhooks", strings.NewReader(`{"name":"evil","url":"https://169.254.169.254/meta"}`))
	whReq.Header.Set("X-Admin-Key", "admin-secret-key-123456")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, whReq)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for SSRF webhook url, got %d: %s", rec.Code, rec.Body.String())
	}

	// 9. Async mode (?async=true) -> 202 Accepted, lalu worker mengirim.
	asyncReq := httptest.NewRequest(http.MethodPost, "/v1/messages?async=true", strings.NewReader(`{"account_id":"bpom","to":["valid@industri.co.id"],"subject":"Async","text":"Halo"}`))
	asyncReq.Header.Set("Authorization", "Bearer "+keyResp.APIKey)
	asyncReq.Header.Set("Idempotency-Key", "capa-async-1")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, asyncReq)
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"status":"queued"`) {
		t.Fatalf("POST /v1/messages?async=true = %d: %s", rec.Code, rec.Body.String())
	}
	if did, err := worker.ProcessNextMessage(context.Background()); err != nil || !did {
		t.Fatalf("worker failed to process async message: did=%v err=%v", did, err)
	}
	if fp.calls != 2 {
		t.Fatalf("expected 2 provider calls after worker ran, got %d", fp.calls)
	}

	// 10. Cek endpoint stats & verify dengan skip_if_sent_within (anti-ban).
	statsReq := httptest.NewRequest(http.MethodGet, "/v1/accounts/bpom/stats", nil)
	statsReq.Header.Set("X-Admin-Key", "admin-secret-key-123456")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, statsReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sent_last_24h":1`) {
		t.Fatalf("GET /v1/accounts/bpom/stats = %d: %s", rec.Code, rec.Body.String())
	}

	verReq := httptest.NewRequest(http.MethodPost, "/v1/accounts/bpom/verify?skip_if_sent_within=120m", nil)
	verReq.Header.Set("X-Admin-Key", "admin-secret-key-123456")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, verReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"skipped":true`) {
		t.Fatalf("POST /v1/accounts/bpom/verify skip = %d: %s", rec.Code, rec.Body.String())
	}
}
