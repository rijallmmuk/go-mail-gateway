package service

import (
	"context"
	"log/slog"
	"math"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

type Worker struct {
	gateway      *Gateway
	webhooks     *WebhookDispatcher
	pollInterval time.Duration
	logger       *slog.Logger
}

func NewWorker(gateway *Gateway, webhooks *WebhookDispatcher, pollInterval time.Duration, logger *slog.Logger) *Worker {
	if pollInterval <= 0 {
		pollInterval = time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Worker{
		gateway:      gateway,
		webhooks:     webhooks,
		pollInterval: pollInterval,
		logger:       logger,
	}
}

// Run memulihkan pesan 'processing' sisa crash ke 'submission_unknown' lalu memproses outbox sampai ctx dibatalkan.
func (w *Worker) Run(ctx context.Context) {
	if n, err := w.gateway.store.RecoverProcessingMessages(ctx); err != nil {
		w.logger.Error("failed to recover in-flight messages on startup", "error", err)
	} else if n > 0 {
		w.logger.Warn("marked interrupted in-flight messages as submission_unknown", "count", n)
	}

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()

	for {
		w.drainOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *Worker) drainOnce(ctx context.Context) {
	for i := 0; i < 20; i++ {
		if ctx.Err() != nil {
			return
		}
		didMsg, err := w.ProcessNextMessage(ctx)
		if err != nil {
			w.logger.Error("outbox message processing error", "error", err)
		}
		didHook := false
		if w.webhooks != nil {
			didHook, err = w.webhooks.ProcessNextDelivery(ctx)
			if err != nil {
				w.logger.Error("webhook delivery error", "error", err)
			}
		}
		if !didMsg && !didHook {
			return
		}
	}
}

// ProcessNextMessage memproses tepat satu pesan dari durable outbox SQLite.
func (w *Worker) ProcessNextMessage(ctx context.Context) (bool, error) {
	job, err := w.gateway.store.ClaimNextMessageJob(ctx, time.Now().UTC())
	if err != nil || job == nil {
		return false, err
	}

	rec := job.Record
	account, err := w.gateway.store.GetAccount(ctx, rec.AccountID)
	if err != nil || !account.Active {
		_ = w.gateway.store.UpdateMessageResult(ctx, rec.ID, domain.StatusDeadLetter, "", 0, "account missing or inactive")
		_ = w.gateway.store.DeleteMessagePayload(ctx, rec.ID)
		if updated, gerr := w.gateway.store.GetMessage(ctx, rec.ID, ""); gerr == nil {
			w.gateway.emitWebhook(ctx, "message.dead_letter", updated)
		}
		return true, nil
	}

	// Cek kuota harian: bila penuh, tunda ke siklus backoff berikutnya (tidak dibuang).
	startOfDay := time.Now().UTC().Truncate(24 * time.Hour)
	sentToday, err := w.gateway.store.CountAccountSentSince(ctx, account.ID, startOfDay)
	if err == nil && sentToday > account.DailyQuota {
		next := startOfDay.Add(24 * time.Hour)
		_ = w.gateway.store.ScheduleMessageRetry(ctx, rec.ID, rec.AttemptCount-1, next, 0, domain.ErrQuotaExceeded.Error())
		return true, nil
	}

	if allowed, retryAfter := w.gateway.limiter.Allow(account.ID, account.RateLimitPerMin); !allowed {
		next := time.Now().UTC().Add(retryAfter)
		_ = w.gateway.store.ScheduleMessageRetry(ctx, rec.ID, rec.AttemptCount-1, next, 0, domain.ErrRateLimited.Error())
		return true, nil
	}

	provider, ok := w.gateway.providers[account.Provider]
	if !ok {
		_ = w.gateway.store.UpdateMessageResult(ctx, rec.ID, domain.StatusDeadLetter, "", 0, "provider not registered")
		_ = w.gateway.store.DeleteMessagePayload(ctx, rec.ID)
		return true, nil
	}

	res, sendErr := provider.Send(ctx, account, job.Payload)
	if sendErr == nil {
		_ = w.gateway.store.UpdateMessageResult(ctx, rec.ID, res.Status, res.ProviderMessageID, res.SMTPCode, "")
		_ = w.gateway.store.DeleteMessagePayload(ctx, rec.ID)
		if updated, gerr := w.gateway.store.GetMessage(ctx, rec.ID, ""); gerr == nil {
			w.gateway.emitWebhook(ctx, "message."+string(updated.Status), updated)
		}
		return true, nil
	}

	// Hasil ambigu (TCP putus setelah DATA): DILARANG auto-retry/failover agar tidak kirim ganda.
	if res.Status == domain.StatusSubmissionUnknown {
		_ = w.gateway.store.UpdateMessageResult(ctx, rec.ID, domain.StatusSubmissionUnknown, res.ProviderMessageID, res.SMTPCode, sendErr.Error())
		_ = w.gateway.store.DeleteMessagePayload(ctx, rec.ID)
		if updated, gerr := w.gateway.store.GetMessage(ctx, rec.ID, ""); gerr == nil {
			w.gateway.emitWebhook(ctx, "message.submission_unknown", updated)
		}
		return true, nil
	}

	// Penolakan permanen (5xx): tidak perlu retry, masuk suppression bila hard bounce penerima tunggal.
	if !res.Temporary {
		_ = w.gateway.store.UpdateMessageResult(ctx, rec.ID, domain.StatusSMTPRejected, res.ProviderMessageID, res.SMTPCode, sendErr.Error())
		_ = w.gateway.store.DeleteMessagePayload(ctx, rec.ID)
		w.gateway.maybeSuppressHardBounce(ctx, rec.ID, rec.Recipients, res.SMTPCode, sendErr.Error())
		if updated, gerr := w.gateway.store.GetMessage(ctx, rec.ID, ""); gerr == nil {
			w.gateway.emitWebhook(ctx, "message.smtp_rejected", updated)
		}
		return true, nil
	}

	// Gangguan sementara (4xx / jaringan sebelum DATA): exponential backoff hingga MaxAttempts -> DLQ.
	if rec.AttemptCount >= rec.MaxAttempts {
		_ = w.gateway.store.UpdateMessageResult(ctx, rec.ID, domain.StatusDeadLetter, res.ProviderMessageID, res.SMTPCode, sendErr.Error())
		_ = w.gateway.store.DeleteMessagePayload(ctx, rec.ID)
		if updated, gerr := w.gateway.store.GetMessage(ctx, rec.ID, ""); gerr == nil {
			w.gateway.emitWebhook(ctx, "message.dead_letter", updated)
		}
		return true, nil
	}

	next := time.Now().UTC().Add(backoffDelay(rec.AttemptCount))
	_ = w.gateway.store.ScheduleMessageRetry(ctx, rec.ID, rec.AttemptCount, next, res.SMTPCode, sendErr.Error())
	if updated, gerr := w.gateway.store.GetMessage(ctx, rec.ID, ""); gerr == nil {
		w.gateway.emitWebhook(ctx, "message.retry_scheduled", updated)
	}
	return true, nil
}

func backoffDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	sec := 10.0 * math.Pow(3.0, float64(attempt-1))
	if sec > 1800 {
		sec = 1800
	}
	return time.Duration(sec) * time.Second
}
