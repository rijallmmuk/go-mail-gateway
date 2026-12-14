package service

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
	"github.com/rijallmmuk/go-mail-gateway/internal/ports"
)

type WebhookDispatcher struct {
	store        ports.Store
	client       *http.Client
	allowPrivate bool
}

func NewWebhookDispatcher(store ports.Store, timeout time.Duration, allowPrivate bool) *WebhookDispatcher {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return safeDialContext(ctx, dialer, network, addr, allowPrivate)
		},
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &WebhookDispatcher{
		store:        store,
		allowPrivate: allowPrivate,
		client: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (d *WebhookDispatcher) ValidateURL(rawURL string) error {
	return ValidateWebhookURL(rawURL, d.allowPrivate)
}

func ValidateWebhookURL(rawURL string, allowPrivate bool) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("%w: invalid url", domain.ErrValidation)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(allowPrivate && scheme == "http") {
		return fmt.Errorf("%w: only https urls are allowed (http requires ALLOW_PRIVATE_WEBHOOKS=true)", domain.ErrUnsafeWebhookURL)
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return fmt.Errorf("%w: missing hostname", domain.ErrValidation)
	}
	if !allowPrivate {
		lower := strings.ToLower(host)
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".internal") || strings.HasSuffix(lower, ".local") {
			return fmt.Errorf("%w: host %q is not public", domain.ErrUnsafeWebhookURL, host)
		}
		if ip, err := netip.ParseAddr(host); err == nil && isPrivateOrRestricted(ip) {
			return fmt.Errorf("%w: ip %q is private or restricted", domain.ErrUnsafeWebhookURL, host)
		}
	}
	return nil
}

func safeDialContext(ctx context.Context, dialer *net.Dialer, network, addr string, allowPrivate bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if allowPrivate {
		return dialer.DialContext(ctx, network, addr)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ipAddr := range ips {
		parsed, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		parsed = parsed.Unmap()
		if isPrivateOrRestricted(parsed) {
			return nil, fmt.Errorf("%w: resolved ip %s is blocked", domain.ErrUnsafeWebhookURL, parsed.String())
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(parsed.String(), port))
	}
	return nil, fmt.Errorf("%w: no safe public ip resolved for %s", domain.ErrUnsafeWebhookURL, host)
}

func isPrivateOrRestricted(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		ip.IsInterfaceLocalMulticast()
}

func (d *WebhookDispatcher) EmitEvent(ctx context.Context, eventType string, data any) error {
	hooks, err := d.store.ListWebhooks(ctx)
	if err != nil || len(hooks) == 0 {
		return err
	}
	envelope, err := json.Marshal(map[string]any{
		"event":       eventType,
		"occurred_at": time.Now().UTC().Format(time.RFC3339Nano),
		"data":        data,
	})
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	for _, h := range hooks {
		if !h.Active || !h.SubscribesTo(eventType) {
			continue
		}
		_ = d.store.EnqueueWebhookDelivery(ctx, domain.WebhookDelivery{
			ID:            uuid.NewString(),
			WebhookID:     h.ID,
			EventType:     eventType,
			PayloadJSON:   string(envelope),
			Status:        "pending",
			MaxAttempts:   5,
			NextAttemptAt: &now,
		})
	}
	return nil
}

// ProcessNextDelivery mengambil 1 antrean webhook jatuh tempo dan mengirimnya bertanda tangan HMAC-SHA256.
func (d *WebhookDispatcher) ProcessNextDelivery(ctx context.Context) (bool, error) {
	job, err := d.store.ClaimNextWebhookDelivery(ctx, time.Now().UTC())
	if err != nil || job == nil {
		return false, err
	}

	hook, err := d.store.GetWebhook(ctx, job.WebhookID)
	if err != nil || !hook.Active {
		_ = d.store.UpdateWebhookDelivery(ctx, job.ID, "failed", job.AttemptCount, nil, 0, "webhook missing or inactive")
		return true, nil
	}

	if err := d.ValidateURL(hook.URL); err != nil {
		_ = d.store.UpdateWebhookDelivery(ctx, job.ID, "failed", job.AttemptCount, nil, 0, err.Error())
		return true, nil
	}

	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	sig := SignWebhookPayload(hook.Secret, ts, []byte(job.PayloadJSON))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hook.URL, bytes.NewReader([]byte(job.PayloadJSON)))
	if err != nil {
		_ = d.store.UpdateWebhookDelivery(ctx, job.ID, "failed", job.AttemptCount, nil, 0, err.Error())
		return true, nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "go-mail-gateway/1.0")
	req.Header.Set("X-Gateway-Event", job.EventType)
	req.Header.Set("X-Gateway-Delivery-ID", job.ID)
	req.Header.Set("X-Gateway-Timestamp", ts)
	req.Header.Set("X-Gateway-Signature", "sha256="+sig)

	resp, sendErr := d.client.Do(req)
	httpCode := 0
	if resp != nil {
		httpCode = resp.StatusCode
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}

	if sendErr == nil && httpCode >= 200 && httpCode < 300 {
		_ = d.store.UpdateWebhookDelivery(ctx, job.ID, "delivered", job.AttemptCount, nil, httpCode, "")
		return true, nil
	}

	errText := fmt.Sprintf("http status %d", httpCode)
	if sendErr != nil {
		errText = sendErr.Error()
	}

	if job.AttemptCount >= job.MaxAttempts {
		_ = d.store.UpdateWebhookDelivery(ctx, job.ID, "failed", job.AttemptCount, nil, httpCode, errText)
		return true, nil
	}

	next := time.Now().UTC().Add(backoffDelay(job.AttemptCount))
	_ = d.store.UpdateWebhookDelivery(ctx, job.ID, "pending", job.AttemptCount, &next, httpCode, errText)
	return true, nil
}

func SignWebhookPayload(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
