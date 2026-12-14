package imap

import (
	"context"
	"crypto/tls"
	"fmt"
	"strconv"
	"strings"

	goimap "github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/rijallmmuk/go-mail-gateway/internal/adapters/bounce"
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

type Config struct {
	Host     string
	Port     int
	Username string
	Password string
	Mailbox  string
}

// Source mengimplementasikan ports.DeliveryEventSource untuk membaca laporan DSN
// (bounce / delivery) dari kotak masuk IMAP secara read-only dengan cursor UID.
type Source struct {
	cfg Config
}

func NewSource(cfg Config) *Source {
	if cfg.Port <= 0 {
		cfg.Port = 993
	}
	if strings.TrimSpace(cfg.Mailbox) == "" {
		cfg.Mailbox = "INBOX"
	}
	return &Source{cfg: cfg}
}

func (s *Source) Poll(ctx context.Context, cursor string) ([]domain.DeliveryEvent, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, cursor, err
	}

	addr := fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.Port)
	c, err := imapclient.DialTLS(addr, &imapclient.Options{
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: s.cfg.Host,
		},
	})
	if err != nil {
		return nil, cursor, fmt.Errorf("imap dial: %w", err)
	}
	defer func() { _ = c.Close() }()

	if err := c.Login(s.cfg.Username, s.cfg.Password).Wait(); err != nil {
		return nil, cursor, fmt.Errorf("imap login: %w", err)
	}
	defer func() { _ = c.Logout().Wait() }()

	if _, err := c.Select(s.cfg.Mailbox, &goimap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		return nil, cursor, fmt.Errorf("imap select %s: %w", s.cfg.Mailbox, err)
	}

	var lastUID uint32
	if cursor != "" {
		if parsed, err := strconv.ParseUint(cursor, 10, 32); err == nil {
			lastUID = uint32(parsed)
		}
	}

	var uidSet goimap.UIDSet
	uidSet.AddRange(goimap.UID(lastUID+1), 0)

	searchData, err := c.UIDSearch(&goimap.SearchCriteria{
		UID: []goimap.UIDSet{uidSet},
		Header: []goimap.SearchCriteriaHeaderField{
			{Key: "Content-Type", Value: "multipart/report"},
		},
	}, nil).Wait()
	if err != nil {
		return nil, cursor, fmt.Errorf("imap search: %w", err)
	}

	uids := searchData.AllUIDs()
	if len(uids) == 0 {
		return nil, cursor, nil
	}

	fetchSet := goimap.UIDSetNum(uids...)
	bodySec := &goimap.FetchItemBodySection{Peek: true}
	fetchCmd := c.Fetch(fetchSet, &goimap.FetchOptions{
		UID:         true,
		BodySection: []*goimap.FetchItemBodySection{bodySec},
	})
	msgs, err := fetchCmd.Collect()
	if err != nil {
		return nil, cursor, fmt.Errorf("imap fetch: %w", err)
	}

	maxUID := lastUID
	events := make([]domain.DeliveryEvent, 0)
	for _, m := range msgs {
		if uint32(m.UID) > maxUID {
			maxUID = uint32(m.UID)
		}
		raw := m.FindBodySection(bodySec)
		if len(raw) == 0 {
			continue
		}
		parsed, err := bounce.ParseDSN(raw)
		if err != nil {
			continue
		}
		events = append(events, parsed...)
	}

	nextCursor := cursor
	if maxUID > lastUID {
		nextCursor = strconv.FormatUint(uint64(maxUID), 10)
	}
	return events, nextCursor, nil
}
