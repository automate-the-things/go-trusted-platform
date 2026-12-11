// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package quicnet

import (
	"net"
	"sync"
	"time"
)

// defaultMaxSources bounds the per-source limiter's table. Source addresses
// are unverified before the handshake, so a spoofed flood must not grow it
// without limit.
const defaultMaxSources = 8192

// tokenBucket is a plain token bucket: rate tokens per second, at most burst.
type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (b *tokenBucket) refill(now time.Time, rate, burst float64) {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * rate
		if b.tokens > burst {
			b.tokens = burst
		}
	}
	b.last = now
}

func (b *tokenBucket) take(now time.Time, rate, burst float64) bool {
	b.refill(now, rate, burst)
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// rateLimiter is a single listener-wide token bucket.
type rateLimiter struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	now   func() time.Time
	b     tokenBucket
}

func newRateLimiter(rate float64, burst int, now func() time.Time) *rateLimiter {
	if burst < 1 {
		burst = 1
	}
	if now == nil {
		now = time.Now
	}
	return &rateLimiter{
		rate:  rate,
		burst: float64(burst),
		now:   now,
		b:     tokenBucket{tokens: float64(burst), last: now()},
	}
}

func (l *rateLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.take(l.now(), l.rate, l.burst)
}

// sourceLimiter keeps one token bucket per source key, bounded to
// maxSources entries.
type sourceLimiter struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	maxSources int
	now        func() time.Time
	sources    map[string]*tokenBucket
}

func newSourceLimiter(rate float64, burst, maxSources int, now func() time.Time) *sourceLimiter {
	if burst < 1 {
		burst = 1
	}
	if maxSources < 1 {
		maxSources = defaultMaxSources
	}
	if now == nil {
		now = time.Now
	}
	return &sourceLimiter{
		rate:       rate,
		burst:      float64(burst),
		maxSources: maxSources,
		now:        now,
		sources:    make(map[string]*tokenBucket),
	}
}

// allow takes one token from key's bucket and reports whether it had one.
func (l *sourceLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.sources[key]
	if !ok {
		if len(l.sources) >= l.maxSources {
			l.evict(now)
		}
		b = &tokenBucket{tokens: l.burst, last: now}
		l.sources[key] = b
	}
	return b.take(now, l.rate, l.burst)
}

// evict drops every source whose bucket has refilled to the burst (it is
// indistinguishable from a new source). If none has, it drops one arbitrary
// entry so the table never exceeds its bound; that source merely gets a
// fresh budget. Called with l.mu held.
func (l *sourceLimiter) evict(now time.Time) {
	for k, b := range l.sources {
		b.refill(now, l.rate, l.burst)
		if b.tokens >= l.burst {
			delete(l.sources, k)
		}
	}
	if len(l.sources) < l.maxSources {
		return
	}
	for k := range l.sources {
		delete(l.sources, k)
		return
	}
}

func (l *sourceLimiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sources)
}

// sourceKey keys a remote address by IP only, so one host cannot escape its
// budget by changing source ports.
func sourceKey(addr net.Addr) string {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.IP.String()
	case nil:
		return ""
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		return host
	}
	return addr.String()
}
