package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/bounce"
	"github.com/rijallmmuk/go-mail-gateway/internal/crypto"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
	"github.com/rijallmmuk/go-mail-gateway/internal/ports"
	"github.com/rijallmmuk/go-mail-gateway/internal/service"
)

type Server struct {
	store       ports.Store
	gateway     *service.Gateway
	webhooks    *service.WebhookDispatcher
	adminAPIKey string
	maxBodySize int64
	maxAttSize  int64
	logger      *slog.Logger
	mux         *http.ServeMux
}

func NewServer(store ports.Store, gateway *service.Gateway, webhooks *service.WebhookDispatcher, adminAPIKey string, maxTotalAttachmentBytes int64, maxAttachmentBytes int64, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	if maxTotalAttachmentBytes <= 0 {
		maxTotalAttachmentBytes = 15 * 1024 * 1024
	}
	if maxAttachmentBytes <= 0 {
		maxAttachmentBytes = 10 * 1024 * 1024
	}

	s := &Server{
		store:       store,
		gateway:     gateway,
		webhooks:    webhooks,
		adminAPIKey: adminAPIKey,
		maxBodySize: maxTotalAttachmentBytes + 2*1024*1024,
		maxAttSize:  maxAttachmentBytes,
		logger:      logger,
		mux:         http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/providers", s.requireAdmin(s.handleListProviders))

	// Rute admin: akun, API key, DLQ, suppression list, webhook, dan ingest DSN bounce.
	s.mux.HandleFunc("POST /v1/accounts", s.requireAdmin(s.handleUpsertAccount))
	s.mux.HandleFunc("POST /v1/accounts/verify", s.requireAdmin(s.handleVerifyRawAccount))
	s.mux.HandleFunc("POST /v1/accounts/{id}/verify", s.requireAdmin(s.handleVerifyStoredAccount))
	s.mux.HandleFunc("GET /v1/accounts/{id}/stats", s.requireAdmin(s.handleAccountStats))
	s.mux.HandleFunc("GET /v1/accounts", s.requireAdmin(s.handleListAccounts))
	s.mux.HandleFunc("DELETE /v1/accounts/{id}", s.requireAdmin(s.handleDeleteAccount))
	s.mux.HandleFunc("POST /v1/api-keys", s.requireAdmin(s.handleCreateAPIKey))
	s.mux.HandleFunc("GET /v1/api-keys", s.requireAdmin(s.handleListAPIKeys))

	s.mux.HandleFunc("GET /v1/dlq", s.requireAdmin(s.handleListDLQ))
	s.mux.HandleFunc("GET /v1/suppressions", s.requireAdmin(s.handleListSuppressions))
	s.mux.HandleFunc("DELETE /v1/suppressions/{email}", s.requireAdmin(s.handleDeleteSuppression))

	s.mux.HandleFunc("POST /v1/webhooks", s.requireAdmin(s.handleCreateWebhook))
	s.mux.HandleFunc("GET /v1/webhooks", s.requireAdmin(s.handleListWebhooks))
	s.mux.HandleFunc("DELETE /v1/webhooks/{id}", s.requireAdmin(s.handleDeleteWebhook))

	s.mux.HandleFunc("POST /v1/events/dsn", s.requireAdmin(s.handleIngestDSN))

	// Rute pengiriman pesan (terautentikasi per aplikasi).
	s.mux.HandleFunc("POST /v1/messages", s.requireAppKey(s.handleSendMessage))
	s.mux.HandleFunc("GET /v1/messages/{id}", s.requireAppKey(s.handleGetMessage))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "degraded",
			"error":  "database unreachable",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleListProviders(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"providers": s.gateway.ProvidersInfo()})
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := extractToken(r, "X-Admin-Key")
		if token == "" || !crypto.ConstantTimeEqual(token, s.adminAPIKey) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid admin key")
			return
		}
		next(w, r)
	}
}

type ctxKeyAPIKey struct{}

func (s *Server) requireAppKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rawToken := extractToken(r, "X-API-Key")
		if rawToken == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing api key")
			return
		}
		key, err := s.store.GetAPIKeyByHash(r.Context(), crypto.HashToken(rawToken))
		if err != nil || !key.Active {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or inactive api key")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyAPIKey{}, key)
		next(w, r.WithContext(ctx))
	}
}

func apiKeyFromContext(ctx context.Context) domain.APIKey {
	k, _ := ctx.Value(ctxKeyAPIKey{}).(domain.APIKey)
	return k
}

func extractToken(r *http.Request, headerName string) string {
	if v := strings.TrimSpace(r.Header.Get(headerName)); v != "" {
		return v
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

type upsertAccountRequest struct {
	ID              string              `json:"id"`
	Name            string              `json:"name"`
	Provider        domain.ProviderType `json:"provider"`
	FromAddress     string              `json:"from_address"`
	FromName        string              `json:"from_name"`
	SMTPHost        string              `json:"smtp_host"`
	SMTPPort        int                 `json:"smtp_port"`
	SMTPUsername    string              `json:"smtp_username"`
	Secret          string              `json:"secret"`
	TLSMode         domain.TLSMode      `json:"tls_mode"`
	AuthMode        domain.AuthMode     `json:"auth_mode"`
	DailyQuota      int                 `json:"daily_quota"`
	RateLimitPerMin int                 `json:"rate_limit_per_min"`
	Active          *bool               `json:"active"`
}

func (s *Server) handleUpsertAccount(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req upsertAccountRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
		return
	}

	active := true
	if req.Active != nil {
		active = *req.Active
	}

	saved, err := s.gateway.UpsertAccount(r.Context(), domain.Account{
		ID:              req.ID,
		Name:            req.Name,
		Provider:        req.Provider,
		FromAddress:     req.FromAddress,
		FromName:        req.FromName,
		SMTPHost:        req.SMTPHost,
		SMTPPort:        req.SMTPPort,
		SMTPUsername:    req.SMTPUsername,
		Secret:          req.Secret,
		TLSMode:         req.TLSMode,
		AuthMode:        req.AuthMode,
		DailyQuota:      req.DailyQuota,
		RateLimitPerMin: req.RateLimitPerMin,
		Active:          active,
	})
	if err != nil {
		s.mapDomainError(w, err, 0)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"account": saved})
}

func (s *Server) handleListAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := s.store.ListAccounts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list accounts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": accounts})
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "account id is required")
		return
	}
	if err := s.store.DeleteAccount(r.Context(), id); err != nil {
		s.mapDomainError(w, err, 0)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleVerifyRawAccount(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req upsertAccountRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
		return
	}
	res, err := s.gateway.VerifyAccount(r.Context(), domain.Account{
		ID:           req.ID,
		Provider:     req.Provider,
		FromAddress:  req.FromAddress,
		SMTPHost:     req.SMTPHost,
		SMTPPort:     req.SMTPPort,
		SMTPUsername: req.SMTPUsername,
		Secret:       req.Secret,
		TLSMode:      req.TLSMode,
		AuthMode:     req.AuthMode,
	})
	if err != nil {
		s.mapDomainError(w, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleVerifyStoredAccount(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "account id is required")
		return
	}
	var skipWithin time.Duration
	if raw := strings.TrimSpace(r.URL.Query().Get("skip_if_sent_within")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid skip_if_sent_within duration (e.g. 120m)")
			return
		}
		skipWithin = d
	}
	res, err := s.gateway.VerifyStoredAccount(r.Context(), id, skipWithin)
	if err != nil {
		s.mapDomainError(w, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAccountStats(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "account id is required")
		return
	}
	stats, err := s.gateway.GetAccountStats(r.Context(), id)
	if err != nil {
		s.mapDomainError(w, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stats": stats})
}

type createAPIKeyRequest struct {
	Name            string   `json:"name"`
	AllowedAccounts []string `json:"allowed_accounts"`
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req createAPIKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "name is required")
		return
	}

	plainKey, err := crypto.GenerateAPIKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to generate key")
		return
	}

	record := domain.APIKey{
		ID:              uuid.NewString(),
		Name:            req.Name,
		KeyHash:         crypto.HashToken(plainKey),
		AllowedAccounts: req.AllowedAccounts,
		Active:          true,
	}
	if err := s.store.CreateAPIKey(r.Context(), record); err != nil {
		s.mapDomainError(w, err, 0)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"api_key": plainKey,
		"key":     record,
	})
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.ListAPIKeys(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list api keys")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"api_keys": keys})
}

func (s *Server) handleListDLQ(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListMessagesByStatus(r.Context(), domain.StatusDeadLetter, 100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list dead-letter messages")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": items})
}

func (s *Server) handleListSuppressions(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListSuppressions(r.Context(), 200)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list suppressions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"suppressions": items})
}

func (s *Server) handleDeleteSuppression(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.PathValue("email"))
	if email == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "email is required")
		return
	}
	if err := s.store.DeleteSuppression(r.Context(), email); err != nil {
		s.mapDomainError(w, err, 0)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type createWebhookRequest struct {
	Name   string   `json:"name"`
	URL    string   `json:"url"`
	Secret string   `json:"secret"`
	Events []string `json:"events"`
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req createWebhookRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.URL = strings.TrimSpace(req.URL)
	if req.Name == "" || req.URL == "" {
		writeError(w, http.StatusUnprocessableEntity, "validation_error", "name and url are required")
		return
	}
	if s.webhooks != nil {
		if err := s.webhooks.ValidateURL(req.URL); err != nil {
			s.mapDomainError(w, err, 0)
			return
		}
	}

	secret := strings.TrimSpace(req.Secret)
	if secret == "" {
		generated, err := crypto.GenerateAPIKey()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to generate webhook secret")
			return
		}
		secret = "whsec_" + strings.TrimPrefix(generated, "gmg_")
	}

	hook := domain.Webhook{
		ID:     uuid.NewString(),
		Name:   req.Name,
		URL:    req.URL,
		Secret: secret,
		Events: req.Events,
		Active: true,
	}
	if err := s.store.CreateWebhook(r.Context(), hook); err != nil {
		s.mapDomainError(w, err, 0)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"webhook": hook,
		"secret":  secret,
	})
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	hooks, err := s.store.ListWebhooks(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list webhooks")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": hooks})
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "webhook id is required")
		return
	}
	if err := s.store.DeleteWebhook(r.Context(), id); err != nil {
		s.mapDomainError(w, err, 0)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleIngestDSN(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "failed to read DSN body")
		return
	}

	events, err := bounce.ParseDSN(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "invalid_dsn", err.Error())
		return
	}

	matched := 0
	for _, ev := range events {
		if _, ok, err := s.gateway.ProcessDeliveryEvent(r.Context(), ev); err == nil && ok {
			matched++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"parsed_events":  len(events),
		"matched_events": matched,
	})
}

type sendMessageJSON struct {
	AccountID  string            `json:"account_id"`
	From       string            `json:"from"`
	FromName   string            `json:"from_name"`
	To         []string          `json:"to"`
	Cc         []string          `json:"cc"`
	Bcc        []string          `json:"bcc"`
	ReplyTo    string            `json:"reply_to"`
	Subject    string            `json:"subject"`
	Text       string            `json:"text"`
	HTML       string            `json:"html"`
	MessageID  string            `json:"message_id"`
	InReplyTo  string            `json:"in_reply_to"`
	References []string          `json:"references"`
	Headers    map[string]string `json:"headers"`
	Async      bool              `json:"async"`
}

func (s *Server) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, s.maxBodySize)

	idempotencyKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idempotencyKey == "" {
		writeError(w, http.StatusBadRequest, "missing_idempotency_key", "Idempotency-Key header is required")
		return
	}

	msg, asyncFlag, err := s.parseSendRequest(r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed size")
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.EqualFold(r.URL.Query().Get("async"), "true") || r.URL.Query().Get("async") == "1" {
		asyncFlag = true
	}

	key := apiKeyFromContext(r.Context())
	resp, err := s.gateway.SendMessage(r.Context(), key, idempotencyKey, msg, asyncFlag)
	if err != nil {
		s.mapDomainError(w, err, resp.RetryAfter)
		return
	}

	statusCode := http.StatusOK
	switch resp.Record.Status {
	case domain.StatusQueued:
		statusCode = http.StatusAccepted
	case domain.StatusSMTPRejected:
		statusCode = http.StatusBadGateway
	case domain.StatusSubmissionUnknown:
		statusCode = http.StatusGatewayTimeout
	}

	writeJSON(w, statusCode, resp)
}

func (s *Server) handleGetMessage(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "message id is required")
		return
	}
	key := apiKeyFromContext(r.Context())
	rec, err := s.store.GetMessage(r.Context(), id, key.ID)
	if err != nil {
		s.mapDomainError(w, err, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": rec})
}

func (s *Server) parseSendRequest(r *http.Request) (domain.Message, bool, error) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))

	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			return domain.Message{}, false, fmt.Errorf("invalid multipart payload: %w", err)
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()

		var req sendMessageJSON
		if meta := strings.TrimSpace(r.FormValue("payload")); meta != "" {
			if err := json.Unmarshal([]byte(meta), &req); err != nil {
				return domain.Message{}, false, errors.New("invalid JSON in multipart 'payload' field")
			}
		} else {
			req = sendMessageJSON{
				AccountID: r.FormValue("account_id"),
				From:      r.FormValue("from"),
				FromName:  r.FormValue("from_name"),
				To:        splitCSVOrMulti(r.MultipartForm.Value["to"]),
				Cc:        splitCSVOrMulti(r.MultipartForm.Value["cc"]),
				Bcc:       splitCSVOrMulti(r.MultipartForm.Value["bcc"]),
				ReplyTo:   r.FormValue("reply_to"),
				Subject:   r.FormValue("subject"),
				Text:      r.FormValue("text"),
				HTML:      r.FormValue("html"),
				MessageID: r.FormValue("message_id"),
				InReplyTo: r.FormValue("in_reply_to"),
				Async:     strings.EqualFold(r.FormValue("async"), "true"),
			}
		}

		msg := toDomainMessage(req)
		if r.MultipartForm != nil {
			for _, fh := range r.MultipartForm.File["attachments"] {
				if fh.Size > s.maxAttSize {
					return domain.Message{}, false, fmt.Errorf("attachment %q exceeds limit (%d bytes)", fh.Filename, s.maxAttSize)
				}
				f, err := fh.Open()
				if err != nil {
					return domain.Message{}, false, fmt.Errorf("open attachment %q: %w", fh.Filename, err)
				}
				data, readErr := io.ReadAll(io.LimitReader(f, s.maxAttSize+1))
				_ = f.Close()
				if readErr != nil {
					return domain.Message{}, false, fmt.Errorf("read attachment %q: %w", fh.Filename, readErr)
				}
				if int64(len(data)) > s.maxAttSize {
					return domain.Message{}, false, fmt.Errorf("attachment %q exceeds limit (%d bytes)", fh.Filename, s.maxAttSize)
				}
				msg.Attachments = append(msg.Attachments, domain.Attachment{
					Filename:    fh.Filename,
					ContentType: fh.Header.Get("Content-Type"),
					Data:        data,
				})
			}
		}
		return msg, req.Async, nil
	}

	var req sendMessageJSON
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return domain.Message{}, false, errors.New("invalid JSON payload")
	}
	return toDomainMessage(req), req.Async, nil
}

func toDomainMessage(req sendMessageJSON) domain.Message {
	return domain.Message{
		AccountID:  strings.TrimSpace(req.AccountID),
		From:       strings.TrimSpace(req.From),
		FromName:   strings.TrimSpace(req.FromName),
		To:         req.To,
		Cc:         req.Cc,
		Bcc:        req.Bcc,
		ReplyTo:    strings.TrimSpace(req.ReplyTo),
		Subject:    req.Subject,
		TextBody:   req.Text,
		HTMLBody:   req.HTML,
		MessageID:  strings.TrimSpace(req.MessageID),
		InReplyTo:  strings.TrimSpace(req.InReplyTo),
		References: req.References,
		Headers:    req.Headers,
	}
}

func splitCSVOrMulti(values []string) []string {
	var out []string
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func (s *Server) mapDomainError(w http.ResponseWriter, err error, retryAfter int) {
	switch {
	case errors.Is(err, domain.ErrValidation),
		errors.Is(err, domain.ErrInvalidFrom),
		errors.Is(err, domain.ErrInsecureForbidden),
		errors.Is(err, domain.ErrSuppressed),
		errors.Is(err, domain.ErrUnsafeWebhookURL):
		writeError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, domain.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, domain.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
	case errors.Is(err, domain.ErrAlreadyExists), errors.Is(err, domain.ErrIdempotencyClash):
		writeError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, domain.ErrQuotaExceeded):
		writeError(w, http.StatusTooManyRequests, "quota_exceeded", err.Error())
	case errors.Is(err, domain.ErrRateLimited):
		if retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		}
		writeError(w, http.StatusTooManyRequests, "rate_limited", err.Error())
	default:
		s.logger.Error("internal request error", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}
