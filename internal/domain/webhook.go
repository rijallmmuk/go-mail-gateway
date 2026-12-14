package domain

import "time"

type Webhook struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	Secret    string    `json:"-"`
	Events    []string  `json:"events"`
	Active    bool      `json:"active"`
	CreatedAt time.Time `json:"created_at"`
}

func (w Webhook) SubscribesTo(eventType string) bool {
	if len(w.Events) == 0 {
		return true
	}
	for _, ev := range w.Events {
		if ev == "*" || ev == eventType {
			return true
		}
	}
	return false
}

type WebhookDelivery struct {
	ID            string     `json:"id"`
	WebhookID     string     `json:"webhook_id"`
	EventType     string     `json:"event_type"`
	PayloadJSON   string     `json:"payload_json"`
	Status        string     `json:"status"` // pending, delivered, failed
	AttemptCount  int        `json:"attempt_count"`
	MaxAttempts   int        `json:"max_attempts"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
	LastHTTPCode  int        `json:"last_http_code,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}
