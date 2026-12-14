package bounce

import (
	"bufio"
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	stdmail "net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/rijallmmuk/go-mail-gateway/internal/domain"
)

// ParseDSN mem-parsing pesan RFC 3464 (multipart/report; report-type=delivery-status)
// menjadi daftar DeliveryEvent berbasis bukti (bounced untuk Action: failed, delivered
// hanya bila server secara eksplisit mengeluarkan Action: delivered).
func ParseDSN(raw []byte) ([]domain.DeliveryEvent, error) {
	msg, err := stdmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}

	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		return nil, nil
	}
	if !strings.EqualFold(mediaType, "multipart/report") {
		return nil, nil
	}
	if rt := strings.ToLower(params["report-type"]); rt != "" && rt != "delivery-status" {
		return nil, nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, nil
	}

	var deliveryStatusBody []byte
	var originalMsgID string

	mr := multipart.NewReader(msg.Body, boundary)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}

		partCT, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		partBytes, err := io.ReadAll(io.LimitReader(part, 1<<20))
		_ = part.Close()
		if err != nil {
			return nil, err
		}

		switch strings.ToLower(partCT) {
		case "message/delivery-status":
			deliveryStatusBody = partBytes
		case "message/rfc822", "text/rfc822-headers":
			if orig, err := stdmail.ReadMessage(bytes.NewReader(partBytes)); err == nil {
				if id := strings.TrimSpace(orig.Header.Get("Message-ID")); id != "" {
					originalMsgID = id
				}
			}
		}
	}

	if len(deliveryStatusBody) == 0 {
		return nil, nil
	}

	blocks := splitDSNBlocks(deliveryStatusBody)
	if len(blocks) == 0 {
		return nil, nil
	}

	// Blok pertama adalah per-message fields; cek Original-Envelope-Id / Message-ID bila belum ada.
	if originalMsgID == "" {
		if firstHdr, err := parseHeaderBlock(blocks[0]); err == nil {
			if v := strings.TrimSpace(firstHdr.Get("Original-Message-Id")); v != "" {
				originalMsgID = v
			}
		}
	}

	occurred := time.Now().UTC()
	if dateHdr := msg.Header.Get("Date"); dateHdr != "" {
		if parsed, err := stdmail.ParseDate(dateHdr); err == nil {
			occurred = parsed.UTC()
		}
	}

	events := make([]domain.DeliveryEvent, 0)
	for _, block := range blocks[1:] {
		hdr, err := parseHeaderBlock(block)
		if err != nil {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(hdr.Get("Action")))
		statusCode := strings.TrimSpace(hdr.Get("Status"))
		recipient := extractDSNRecipient(hdr.Get("Final-Recipient"))
		if recipient == "" {
			recipient = extractDSNRecipient(hdr.Get("Original-Recipient"))
		}
		diagnostic := strings.TrimSpace(hdr.Get("Diagnostic-Code"))

		var mapped domain.SubmissionStatus
		switch action {
		case "failed":
			mapped = domain.StatusBounced
		case "delivered":
			mapped = domain.StatusDelivered
		default:
			// delayed/relayed/expanded belum menjadi bukti terminal bounce/delivered.
			continue
		}

		events = append(events, domain.DeliveryEvent{
			ProviderMessageID: originalMsgID,
			Status:            mapped,
			Recipient:         recipient,
			EnhancedCode:      statusCode,
			Permanent:         action == "failed" && strings.HasPrefix(statusCode, "5."),
			Reason:            diagnostic,
			OccurredAt:        occurred,
		})
	}

	return events, nil
}

func splitDSNBlocks(data []byte) [][]byte {
	normalized := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	rawBlocks := bytes.Split(normalized, []byte("\n\n"))
	out := make([][]byte, 0, len(rawBlocks))
	for _, b := range rawBlocks {
		trimmed := bytes.TrimSpace(b)
		if len(trimmed) > 0 {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseHeaderBlock(block []byte) (textproto.MIMEHeader, error) {
	buf := append(append([]byte{}, block...), []byte("\r\n\r\n")...)
	tp := textproto.NewReader(bufio.NewReader(bytes.NewReader(buf)))
	return tp.ReadMIMEHeader()
}

func extractDSNRecipient(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, after, ok := strings.Cut(raw, ";"); ok {
		return strings.ToLower(strings.TrimSpace(after))
	}
	return strings.ToLower(raw)
}
