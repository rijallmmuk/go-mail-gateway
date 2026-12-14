package service

import (
	"sync"
	"time"
)

// AccountRateLimiter membatasi pengiriman per menit per akun memakai sliding window 60 detik.
type AccountRateLimiter struct {
	mu      sync.Mutex
	windows map[string][]time.Time
	nowFunc func() time.Time
}

func NewAccountRateLimiter() *AccountRateLimiter {
	return &AccountRateLimiter{
		windows: make(map[string][]time.Time),
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

func (l *AccountRateLimiter) Allow(accountID string, limitPerMin int) (allowed bool, retryAfter time.Duration) {
	if limitPerMin <= 0 {
		return true, 0
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFunc()
	cutoff := now.Add(-time.Minute)
	entries := l.windows[accountID]

	kept := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}

	if len(kept) >= limitPerMin {
		l.windows[accountID] = kept
		retry := kept[0].Add(time.Minute).Sub(now)
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}

	kept = append(kept, now)
	l.windows[accountID] = kept
	return true, 0
}
