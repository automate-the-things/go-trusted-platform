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
	"container/list"
	"math"
	"net"
	"net/netip"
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

// ipv6SourcePrefixBits is the prefix an IPv6 source is keyed by: a host
// usually holds a whole /64 and could rotate addresses within it.
const ipv6SourcePrefixBits = 64

// sourceLimiter keeps one token bucket per source key in an LRU table
// bounded to maxSources entries. Every operation is O(1): allow runs on
// quic-go's single server loop, so it must never scan the table.
//
// When the table is full, a new source evicts only the least recently seen
// entry. An attempt, allowed or refused, marks its source most recently
// seen, so a source that is actively flooding stays resident and drained.
// The trade-off: a source evicted after being idle longest gets a fresh
// burst when it returns.
type sourceLimiter struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	maxSources int
	now        func() time.Time
	order      *list.List // front = most recently seen; Value is *sourceEntry
	sources    map[string]*list.Element
}

type sourceEntry struct {
	key string
	b   tokenBucket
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
		order:      list.New(),
		sources:    make(map[string]*list.Element),
	}
}

// allow takes one token from key's bucket and reports whether it had one.
func (l *sourceLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if el, ok := l.sources[key]; ok {
		l.order.MoveToFront(el)
		return el.Value.(*sourceEntry).b.take(now, l.rate, l.burst)
	}
	if l.order.Len() >= l.maxSources {
		if lru := l.order.Back(); lru != nil {
			l.order.Remove(lru)
			delete(l.sources, lru.Value.(*sourceEntry).key)
		}
	}
	e := &sourceEntry{key: key, b: tokenBucket{tokens: l.burst, last: now}}
	l.sources[key] = l.order.PushFront(e)
	return e.b.take(now, l.rate, l.burst)
}

func (l *sourceLimiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.order.Len()
}

// sourceKey keys a remote address by IP only, so one host cannot escape its
// budget by changing source ports. An IPv4 address (IPv4-mapped included)
// keys as itself; an IPv6 address keys as its /64, so a host cannot escape
// by rotating addresses within its prefix. Zones are dropped.
func sourceKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	ip, ok := remoteIP(addr)
	if !ok {
		return addr.String()
	}
	if ip.Is4() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, ipv6SourcePrefixBits).Masked().String()
}

// prefixKey keys a remote address by its aggregated prefix: an IPv4 address
// (IPv4-mapped included) masked to bits4, an IPv6 address masked to bits6.
// A remote that is not an IP keys as itself.
func prefixKey(addr net.Addr, bits4, bits6 int) string {
	if addr == nil {
		return ""
	}
	ip, ok := remoteIP(addr)
	if !ok {
		return addr.String()
	}
	bits := bits6
	if ip.Is4() {
		bits = bits4
	}
	return netip.PrefixFrom(ip, bits).Masked().String()
}

// remoteIP returns addr's IP, unmapped and without its zone.
func remoteIP(addr net.Addr) (netip.Addr, bool) {
	var ip netip.Addr
	ok := false
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil {
			return netip.Addr{}, false
		}
		ip, ok = netip.AddrFromSlice(a.IP)
	case *net.TCPAddr:
		if a == nil {
			return netip.Addr{}, false
		}
		ip, ok = netip.AddrFromSlice(a.IP)
	default:
		host := addr.String()
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		var err error
		ip, err = netip.ParseAddr(host)
		ok = err == nil
	}
	if !ok {
		return netip.Addr{}, false
	}
	return ip.Unmap().WithZone(""), true
}

// Default aggregation of the per-prefix limit: an IPv4 source counts
// against its /24, an IPv6 source against its /48.
const (
	DefaultPrefixBits4 = 24
	DefaultPrefixBits6 = 48
)

// PreAuthLimit is the stack's pre-authentication rate limit: a token bucket
// per source IP (an IPv6 source is its /64) and a token bucket per
// aggregated prefix, each kept in an LRU table bounded to a fixed number of
// entries. A rate is tokens per second, a burst the bucket size (below 1 is
// taken as 1); a rate of 0 turns that bucket off. An attempt is admitted
// only when its source bucket and then its prefix bucket each have a token.
type PreAuthLimit struct {
	PerSourceRate  float64
	PerSourceBurst int

	PerPrefixRate  float64
	PerPrefixBurst int

	// PrefixBits4 and PrefixBits6 are the prefix lengths IPv4 and IPv6
	// sources aggregate to for the per-prefix bucket. 0 means
	// DefaultPrefixBits4 / DefaultPrefixBits6.
	PrefixBits4 int
	PrefixBits6 int
}

// Validate returns a *ConfigError when a rate is negative or not finite,
// or a prefix length is outside 0..32 (IPv4) or 0..128 (IPv6).
func (l PreAuthLimit) Validate() error {
	for _, r := range []struct {
		field string
		v     float64
	}{{"PerSourceRate", l.PerSourceRate}, {"PerPrefixRate", l.PerPrefixRate}} {
		if r.v < 0 || math.IsNaN(r.v) || math.IsInf(r.v, 0) {
			return &ConfigError{Field: r.field, Reason: "must be a finite rate >= 0"}
		}
	}
	if l.PrefixBits4 < 0 || l.PrefixBits4 > 32 {
		return &ConfigError{Field: "PrefixBits4", Reason: "must be 0..32"}
	}
	if l.PrefixBits6 < 0 || l.PrefixBits6 > 128 {
		return &ConfigError{Field: "PrefixBits6", Reason: "must be 0..128"}
	}
	return nil
}

// Admitter applies a PreAuthLimit to connection attempts or datagrams. It
// is safe for concurrent use. A nil *Admitter admits everything.
type Admitter struct {
	sources  *sourceLimiter
	prefixes *sourceLimiter
	bits4    int
	bits6    int
}

// NewAdmitter checks l and returns its Admitter. An Admitter whose rates
// are both 0 admits everything.
func NewAdmitter(l PreAuthLimit) (*Admitter, error) {
	return newAdmitter(l, nil)
}

func newAdmitter(l PreAuthLimit, now func() time.Time) (*Admitter, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	a := &Admitter{bits4: l.PrefixBits4, bits6: l.PrefixBits6}
	if a.bits4 == 0 {
		a.bits4 = DefaultPrefixBits4
	}
	if a.bits6 == 0 {
		a.bits6 = DefaultPrefixBits6
	}
	if l.PerSourceRate > 0 {
		a.sources = newSourceLimiter(l.PerSourceRate, l.PerSourceBurst, defaultMaxSources, now)
	}
	if l.PerPrefixRate > 0 {
		a.prefixes = newSourceLimiter(l.PerPrefixRate, l.PerPrefixBurst, defaultMaxSources, now)
	}
	return a, nil
}

// Allow takes one attempt from addr's source bucket and then from its
// prefix bucket. It returns ErrSourceRateLimited or ErrPrefixRateLimited
// when the bucket is empty; an attempt refused on its source does not
// count against its prefix.
func (a *Admitter) Allow(addr net.Addr) error {
	if a == nil {
		return nil
	}
	if a.sources != nil && !a.sources.allow(sourceKey(addr)) {
		return ErrSourceRateLimited
	}
	if a.prefixes != nil && !a.prefixes.allow(prefixKey(addr, a.bits4, a.bits6)) {
		return ErrPrefixRateLimited
	}
	return nil
}
