package bounce

import (
	"testing"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

func TestParseDSNFailedAndDelivered(t *testing.T) {
	rawBounce := `From: Mail Delivery Subsystem <mailer-daemon@googlemail.com>
To: sender@example.com
Subject: Delivery Status Notification (Failure)
Date: Mon, 14 Dec 2026 10:00:00 +0700
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="dsn-boundary"

--dsn-boundary
Content-Type: text/plain; charset=UTF-8

Address not found.

--dsn-boundary
Content-Type: message/delivery-status

Reporting-MTA: dns; googlemail.com
Arrival-Date: Mon, 14 Dec 2026 09:59:50 +0700

Final-Recipient: rfc822; tidakada@industri.co.id
Action: failed
Status: 5.1.1
Diagnostic-Code: smtp; 550-5.1.1 The email account does not exist.

--dsn-boundary
Content-Type: message/rfc822

From: sender@example.com
To: tidakada@industri.co.id
Message-ID: <capa-999@gateway.local>
Subject: Pemberitahuan CAPA

Body asli.
--dsn-boundary--
`

	events, err := ParseDSN([]byte(rawBounce))
	if err != nil {
		t.Fatalf("ParseDSN failed: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	ev := events[0]
	if ev.Status != domain.StatusBounced || !ev.Permanent || ev.EnhancedCode != "5.1.1" || ev.Recipient != "tidakada@industri.co.id" || ev.ProviderMessageID != "<capa-999@gateway.local>" {
		t.Fatalf("unexpected bounce event: %+v", ev)
	}

	rawDelivered := `From: postmaster@recipient.org
To: sender@example.com
Subject: Delivered
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="b2"

--b2
Content-Type: message/delivery-status

Reporting-MTA: dns; recipient.org

Final-Recipient: rfc822; pic@recipient.org
Action: delivered
Status: 2.1.5
Diagnostic-Code: smtp; 250 2.1.5 Delivered

--b2
Content-Type: text/rfc822-headers

Message-ID: <capa-1000@gateway.local>
--b2--
`
	delivEvents, err := ParseDSN([]byte(rawDelivered))
	if err != nil || len(delivEvents) != 1 {
		t.Fatalf("expected 1 delivered event, got %+v err=%v", delivEvents, err)
	}
	if delivEvents[0].Status != domain.StatusDelivered || delivEvents[0].Permanent || delivEvents[0].ProviderMessageID != "<capa-1000@gateway.local>" {
		t.Fatalf("unexpected delivered event: %+v", delivEvents[0])
	}
}
