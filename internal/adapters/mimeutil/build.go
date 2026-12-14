package mimeutil

import (
	"bytes"
	"fmt"
	netmail "net/mail"
	"strings"

	mail "github.com/wneessen/go-mail"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

// BuildMailMsg menyusun pesan RFC 5322 standar memakai go-mail agar konsisten antara adapter SMTP dan Gmail API.
func BuildMailMsg(account domain.Account, msg domain.Message) (*mail.Msg, error) {
	m := mail.NewMsg()

	fromAddr := account.FromAddress
	if msg.From != "" {
		fromAddr = msg.From
	}
	fromName := account.FromName
	if msg.FromName != "" {
		fromName = msg.FromName
	}

	if fromName != "" {
		if err := m.FromFormat(fromName, fromAddr); err != nil {
			return nil, fmt.Errorf("%w: invalid from address: %v", domain.ErrValidation, err)
		}
	} else {
		if err := m.From(fromAddr); err != nil {
			return nil, fmt.Errorf("%w: invalid from address: %v", domain.ErrValidation, err)
		}
	}

	if err := m.To(msg.To...); err != nil {
		return nil, fmt.Errorf("%w: invalid to address: %v", domain.ErrValidation, err)
	}
	if len(msg.Cc) > 0 {
		if err := m.Cc(msg.Cc...); err != nil {
			return nil, fmt.Errorf("%w: invalid cc address: %v", domain.ErrValidation, err)
		}
	}
	if len(msg.Bcc) > 0 {
		if err := m.Bcc(msg.Bcc...); err != nil {
			return nil, fmt.Errorf("%w: invalid bcc address: %v", domain.ErrValidation, err)
		}
	}
	if msg.ReplyTo != "" {
		addresses, err := netmail.ParseAddressList(msg.ReplyTo)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid reply_to address: %v", domain.ErrValidation, err)
		}
		m.ReplyToMailAddress(addresses...)
	}

	m.Subject(msg.Subject)

	if msg.MessageID != "" {
		cleanID := strings.Trim(strings.TrimSpace(msg.MessageID), "<>")
		m.SetMessageIDWithValue(cleanID)
	} else {
		m.SetMessageID()
	}

	if msg.InReplyTo != "" {
		m.SetGenHeader(mail.HeaderInReplyTo, FormatAngleBracket(msg.InReplyTo))
	}
	if len(msg.References) > 0 {
		refs := make([]string, 0, len(msg.References))
		for _, r := range msg.References {
			if clean := FormatAngleBracket(r); clean != "" {
				refs = append(refs, clean)
			}
		}
		if len(refs) > 0 {
			m.SetGenHeader(mail.HeaderReferences, strings.Join(refs, " "))
		}
	}

	for k, v := range msg.Headers {
		key := strings.TrimSpace(k)
		if !strings.HasPrefix(strings.ToLower(key), "x-") {
			continue
		}
		if strings.ContainsAny(key+v, "\r\n") {
			return nil, fmt.Errorf("%w: invalid newline in custom header %q", domain.ErrValidation, key)
		}
		m.SetGenHeader(mail.Header(key), v)
	}

	switch {
	case msg.TextBody != "" && msg.HTMLBody != "":
		m.SetBodyString(mail.TypeTextPlain, msg.TextBody)
		m.AddAlternativeString(mail.TypeTextHTML, msg.HTMLBody)
	case msg.HTMLBody != "":
		m.SetBodyString(mail.TypeTextHTML, msg.HTMLBody)
	default:
		m.SetBodyString(mail.TypeTextPlain, msg.TextBody)
	}

	for _, att := range msg.Attachments {
		var fileOpts []mail.FileOption
		if att.ContentType != "" {
			fileOpts = append(fileOpts, mail.WithFileContentType(mail.ContentType(att.ContentType)))
		}
		m.AttachReadSeeker(att.Filename, bytes.NewReader(att.Data), fileOpts...)
	}

	return m, nil
}

func FormatAngleBracket(raw string) string {
	clean := strings.TrimSpace(strings.Trim(strings.TrimSpace(raw), "<>"))
	if clean == "" || strings.ContainsAny(clean, "\r\n ") {
		return ""
	}
	return "<" + clean + ">"
}
