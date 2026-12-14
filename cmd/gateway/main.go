package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/gmailapi"
	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/msgraph"
	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/mysql"
	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/smtp"
	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/sqlite"
	"github.com/rijallmmuk/go-mail-gateway/internal/config"
	"github.com/rijallmmuk/go-mail-gateway/internal/crypto"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
	"github.com/rijallmmuk/go-mail-gateway/internal/httpapi"
	"github.com/rijallmmuk/go-mail-gateway/internal/ports"
	"github.com/rijallmmuk/go-mail-gateway/internal/service"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "run HTTP healthcheck against local gateway and exit")
	flag.Parse()

	if *healthcheck {
		os.Exit(runHealthcheck())
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.LoadFromEnv()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}

	box, err := crypto.NewSecretBox(cfg.MasterKey)
	if err != nil {
		logger.Error("failed to initialize cipher", "error", err)
		os.Exit(1)
	}

	var store ports.Store
	switch cfg.DBDriver {
	case "mysql":
		store, err = mysql.Open(cfg.MySQLDSN, box)
	default:
		store, err = sqlite.Open(cfg.SQLitePath, box)
	}
	if err != nil {
		logger.Error("failed to open store", "driver", cfg.DBDriver, "error", err)
		os.Exit(1)
	}
	defer func() { _ = store.Close() }()

	if cfg.BootstrapAppKey != "" {
		err := store.CreateAPIKey(context.Background(), domain.APIKey{
			ID:              uuid.NewString(),
			Name:            cfg.BootstrapAppKeyName,
			KeyHash:         crypto.HashToken(cfg.BootstrapAppKey),
			AllowedAccounts: []string{"*"},
			Active:          true,
		})
		if err != nil && !errors.Is(err, domain.ErrAlreadyExists) {
			logger.Error("failed to bootstrap app api key", "error", err)
			os.Exit(1)
		}
	}

	smtpProvider := smtp.NewProvider(cfg.SMTPTimeout, cfg.AllowInsecureSMTP, cfg.ForceIPv4)
	gmailProvider := gmailapi.NewProvider(cfg.SMTPTimeout)
	graphProvider := msgraph.NewProvider(cfg.SMTPTimeout)
	webhooks := service.NewWebhookDispatcher(store, cfg.WebhookTimeout, cfg.AllowPrivateWebhooks)
	gw := service.NewGateway(store, map[domain.ProviderType]ports.EmailProvider{
		domain.ProviderSMTP:     smtpProvider,
		domain.ProviderGmailAPI: gmailProvider,
		domain.ProviderMSGraph:  graphProvider,
	}, webhooks, service.Limits{
		MaxAttachmentBytes:       cfg.MaxAttachmentBytes,
		MaxTotalAttachmentsBytes: cfg.MaxTotalAttachmentsBytes,
		MaxRecipientsPerMessage:  cfg.MaxRecipientsPerMessage,
		MaxRetryAttempts:         cfg.MaxRetryAttempts,
		AllowInsecureSMTP:        cfg.AllowInsecureSMTP,
	})

	worker := service.NewWorker(gw, webhooks, cfg.WorkerPollInterval, logger)
	api := httpapi.NewServer(store, gw, webhooks, cfg.AdminAPIKey, cfg.MaxTotalAttachmentsBytes, cfg.MaxAttachmentBytes, logger)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           api,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		worker.Run(ctx)
	}()

	go func() {
		logger.Info("go-mail-gateway listening",
			"addr", cfg.ListenAddr,
			"db_driver", cfg.DBDriver,
			"allow_insecure_smtp", cfg.AllowInsecureSMTP,
			"allow_private_webhooks", cfg.AllowPrivateWebhooks,
		)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server stopped unexpectedly", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down gracefully")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful http shutdown failed", "error", err)
	}
	wg.Wait()
}

func runHealthcheck() int {
	target := strings.TrimSpace(os.Getenv("HEALTHCHECK_URL"))
	if target == "" {
		addr := strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
		if addr == "" {
			addr = "127.0.0.1:8085"
		}
		_, port, err := net.SplitHostPort(addr)
		if err != nil || port == "" {
			port = "8085"
		}
		target = fmt.Sprintf("http://127.0.0.1:%s/health", port)
	}

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy: nil, // Bypass proxy agar probe loopback selalu langsung.
		},
	}
	resp, err := client.Get(target)
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return 0
	}
	return 1
}
