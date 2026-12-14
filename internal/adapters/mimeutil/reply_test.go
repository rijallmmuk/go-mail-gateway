package mimeutil

import (
	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
	"testing"
)

func TestMultipleReplyAddresses(t *testing.T) {
	m, err := BuildMailMsg(domain.Account{FromAddress: "from@example.org"}, domain.Message{To: []string{"pic@example.org"}, ReplyTo: "staff@example.org, office@example.org"})
	if err != nil {
		t.Fatal(err)
	}
	r := m.GetReplyTo()
	if len(r) != 2 || r[0].Address != "staff@example.org" || r[1].Address != "office@example.org" {
		t.Fatal(r)
	}
}
