package smtp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

type mockSMTPMode int

const (
	modeAccept mockSMTPMode = iota
	modeRejectRcpt550
	modeDropAfterData
)

func startMockSMTP(t *testing.T, mode mockSMTPMode) (host string, port int, captured func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var rawData strings.Builder

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := func(line string) { _, _ = c.Write([]byte(line + "\r\n")) }
				w("220 mock.local ESMTP")
				inData := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					if inData {
						if trimmed == "." {
							inData = false
							if mode == modeDropAfterData {
								return // Putus TCP tepat setelah terminator DATA tanpa 250 OK.
							}
							w("250 2.0.0 OK queued")
							continue
						}
						mu.Lock()
						rawData.WriteString(line)
						mu.Unlock()
						continue
					}

					upper := strings.ToUpper(trimmed)
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						w("250-mock.local")
						w("250 SIZE 20971520")
					case strings.HasPrefix(upper, "MAIL FROM:"):
						w("250 2.1.0 OK")
					case strings.HasPrefix(upper, "RCPT TO:"):
						if mode == modeRejectRcpt550 {
							w("550 5.1.1 User unknown")
						} else {
							w("250 2.1.5 OK")
						}
					case upper == "DATA":
						inData = true
						w("354 End data with <CR><LF>.<CR><LF>")
					case upper == "QUIT":
						w("221 Bye")
						return
					case upper == "RSET":
						w("250 OK")
					default:
						w("250 OK")
					}
				}
			}(conn)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() string {
		mu.Lock()
		defer mu.Unlock()
		return rawData.String()
	}
}

func TestProviderRejectsInsecureTLSByDefault(t *testing.T) {
	p := NewProvider(5*time.Second, false)
	acc := domain.Account{
		ID:          "local",
		FromAddress: "sender@example.com",
		SMTPHost:    "127.0.0.1",
		SMTPPort:    1025,
		TLSMode:     domain.TLSModeNone,
		AuthMode:    domain.AuthModeNone,
	}
	_, err := p.Send(context.Background(), acc, domain.Message{
		To:       []string{"rcpt@example.org"},
		Subject:  "Tes",
		TextBody: "Halo",
	})
	if !errors.Is(err, domain.ErrInsecureForbidden) {
		t.Fatalf("expected ErrInsecureForbidden, got %v", err)
	}
}

func TestProviderSendAcceptsWithThreadingAndAttachment(t *testing.T) {
	host, port, captured := startMockSMTP(t, modeAccept)
	p := NewProvider(5*time.Second, true)
	acc := domain.Account{
		ID:          "local",
		FromAddress: "sinata@pom.go.id",
		FromName:    "SINATA BPOM",
		SMTPHost:    host,
		SMTPPort:    port,
		TLSMode:     domain.TLSModeNone,
		AuthMode:    domain.AuthModeNone,
	}

	res, err := p.Send(context.Background(), acc, domain.Message{
		To:         []string{"pic@industri.co.id"},
		ReplyTo:    "balas@pom.go.id",
		Subject:    "Pemberitahuan CAPA #101",
		TextBody:   "Isi teks biasa",
		HTMLBody:   "<p>Isi <strong>HTML</strong></p>",
		InReplyTo:  "prev-msg@pom.go.id",
		References: []string{"root-msg@pom.go.id", "prev-msg@pom.go.id"},
		Headers:    map[string]string{"X-Case-ID": "CAPA-101"},
		Attachments: []domain.Attachment{
			{Filename: "surat.txt", ContentType: "text/plain", Data: []byte("Lampiran resmi")},
		},
	})
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if res.Status != domain.StatusSMTPAccepted || res.SMTPCode != 250 || res.ProviderMessageID == "" {
		t.Fatalf("unexpected result: %+v", res)
	}

	raw := captured()
	for _, want := range []string{
		"In-Reply-To: <prev-msg@pom.go.id>",
		"References: <root-msg@pom.go.id> <prev-msg@pom.go.id>",
		"X-Case-ID: CAPA-101",
		`filename="surat.txt"`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("expected raw SMTP DATA to contain %q\n--- RAW ---\n%s", want, raw)
		}
	}
}

func TestProviderClassifies550RejectAndDropAfterData(t *testing.T) {
	p := NewProvider(5*time.Second, true)

	// 1. 550 User unknown -> smtp_rejected permanen.
	host550, port550, _ := startMockSMTP(t, modeRejectRcpt550)
	acc550 := domain.Account{
		ID:          "local",
		FromAddress: "sender@example.com",
		SMTPHost:    host550,
		SMTPPort:    port550,
		TLSMode:     domain.TLSModeNone,
		AuthMode:    domain.AuthModeNone,
	}
	res550, err := p.Send(context.Background(), acc550, domain.Message{
		To:       []string{"ghost@example.org"},
		Subject:  "Tes 550",
		TextBody: "Body",
	})
	if err == nil {
		t.Fatal("expected error for 550 rejection")
	}
	if res550.Status != domain.StatusSMTPRejected || res550.SMTPCode != 550 || res550.Temporary {
		t.Fatalf("expected permanent 550 smtp_rejected, got %+v (err=%v)", res550, err)
	}

	// 2. TCP putus setelah terminator DATA -> submission_unknown (ambigu).
	hostDrop, portDrop, _ := startMockSMTP(t, modeDropAfterData)
	accDrop := acc550
	accDrop.SMTPHost = hostDrop
	accDrop.SMTPPort = portDrop
	resDrop, err := p.Send(context.Background(), accDrop, domain.Message{
		To:       []string{"user@example.org"},
		Subject:  "Tes Drop",
		TextBody: "Body",
	})
	if err == nil {
		t.Fatal("expected error for dropped connection after DATA")
	}
	if resDrop.Status != domain.StatusSubmissionUnknown || resDrop.Category != domain.ErrCatSubmissionUnknown {
		t.Fatalf("expected submission_unknown, got %+v (err=%v)", resDrop, err)
	}
	_ = fmt.Sprintf("%v", resDrop)
}

func TestProviderVerifyHandshakeSuccessAuth535AndClosedPort(t *testing.T) {
	p := NewProvider(5*time.Second, true, true)

	// 1. Handshake sukses ke mock SMTP.
	hostOK, portOK, _ := startMockSMTP(t, modeAccept)
	resOK := p.Verify(context.Background(), domain.Account{
		ID:          "ok",
		FromAddress: "sender@example.com",
		SMTPHost:    hostOK,
		SMTPPort:    portOK,
		TLSMode:     domain.TLSModeNone,
		AuthMode:    domain.AuthModeNone,
	})
	if !resOK.OK || resOK.Category != domain.ErrCatNone {
		t.Fatalf("expected Verify OK, got %+v", resOK)
	}

	// 2. Port tertutup -> connection_error.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	resClosed := p.Verify(context.Background(), domain.Account{
		ID:          "closed",
		FromAddress: "sender@example.com",
		SMTPHost:    "127.0.0.1",
		SMTPPort:    closedPort,
		TLSMode:     domain.TLSModeNone,
		AuthMode:    domain.AuthModeNone,
	})
	if resClosed.OK || resClosed.Category != domain.ErrCatConnectionError {
		t.Fatalf("expected connection_error for closed port, got %+v", resClosed)
	}

	// 3. Klasifikasi 535 -> auth_failed.
	if got := classifyErrorCategory(535, "5.7.8", "535 5.7.8 Username and Password not accepted"); got != domain.ErrCatAuthFailed {
		t.Fatalf("expected auth_failed, got %q", got)
	}
}
