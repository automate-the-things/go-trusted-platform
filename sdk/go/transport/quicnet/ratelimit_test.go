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
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func TestSourceLimiter_RefillAndIsolation(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	l := newSourceLimiter(1, 2, 16, clk.now)

	if !l.allow("10.0.0.1") || !l.allow("10.0.0.1") {
		t.Fatal("burst of 2 not allowed")
	}
	if l.allow("10.0.0.1") {
		t.Fatal("third immediate attempt allowed over burst")
	}
	// Another source has its own budget.
	if !l.allow("10.0.0.2") {
		t.Fatal("second source refused by the first source's budget")
	}

	clk.advance(500 * time.Millisecond)
	if l.allow("10.0.0.1") {
		t.Fatal("allowed before a full token refilled")
	}
	clk.advance(500 * time.Millisecond)
	if !l.allow("10.0.0.1") {
		t.Fatal("not allowed after one token refilled")
	}
	if l.allow("10.0.0.1") {
		t.Fatal("refill granted more than the elapsed rate")
	}

	// Refill never exceeds the burst.
	clk.advance(time.Hour)
	for i := 0; i < 2; i++ {
		if !l.allow("10.0.0.1") {
			t.Fatalf("attempt %d refused after a long idle", i)
		}
	}
	if l.allow("10.0.0.1") {
		t.Fatal("idle refill exceeded the burst")
	}
}

func TestSourceLimiter_Bounded(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	l := newSourceLimiter(1, 1, 4, clk.now)
	for i := 0; i < 100; i++ {
		l.allow(net.IPv4(10, 1, byte(i>>8), byte(i)).String())
		if n := l.size(); n > 4 {
			t.Fatalf("limiter holds %d sources, bound is 4", n)
		}
	}
}

func TestSourceKey_IgnoresPort(t *testing.T) {
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1111}
	b := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222}
	if sourceKey(a) != sourceKey(b) {
		t.Fatalf("sourceKey differs by port: %q vs %q", sourceKey(a), sourceKey(b))
	}
}

// has reports whether key is resident in the limiter's table without
// touching its recency order.
func (l *sourceLimiter) has(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.sources[key]
	return ok
}

func TestSourceKey_IPv6By64(t *testing.T) {
	udp := func(s string) net.Addr { return &net.UDPAddr{IP: net.ParseIP(s), Port: 4433} }

	a := sourceKey(udp("2001:db8:1:2::1"))
	if b := sourceKey(udp("2001:db8:1:2:ffff::9")); a != b {
		t.Fatalf("same /64 keyed apart: %q vs %q", a, b)
	}
	if want := "2001:db8:1:2::/64"; a != want {
		t.Fatalf("IPv6 key = %q, want %q", a, want)
	}
	if c := sourceKey(udp("2001:db8:1:3::1")); c == a {
		t.Fatalf("different /64 keyed together: %q", c)
	}

	mapped := sourceKey(udp("::ffff:10.0.0.1"))
	if v4 := sourceKey(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1)}); mapped != v4 || mapped != "10.0.0.1" {
		t.Fatalf("IPv4-mapped key = %q, IPv4 key = %q, want both 10.0.0.1", mapped, v4)
	}

	zoned := sourceKey(&net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0", Port: 1})
	if want := "fe80::/64"; zoned != want {
		t.Fatalf("zoned key = %q, want %q", zoned, want)
	}

	tcp := sourceKey(&net.TCPAddr{IP: net.ParseIP("2001:db8:1:2::77"), Port: 443})
	if tcp != a {
		t.Fatalf("non-UDP addr key = %q, want %q", tcp, a)
	}
	tcp4 := sourceKey(&net.TCPAddr{IP: net.ParseIP("::ffff:10.0.0.1"), Port: 443})
	if tcp4 != "10.0.0.1" {
		t.Fatalf("non-UDP IPv4-mapped key = %q, want 10.0.0.1", tcp4)
	}
	if k := sourceKey(nil); k != "" {
		t.Fatalf("nil addr key = %q, want empty", k)
	}
}

func TestSourceLimiter_IPv6RotationRefused(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	l := newSourceLimiter(1, 1, 16, clk.now)
	key := func(ip net.IP) string { return sourceKey(&net.UDPAddr{IP: ip, Port: 4433}) }

	if !l.allow(key(net.ParseIP("2001:db8::1"))) {
		t.Fatal("first attempt from the /64 refused")
	}
	for i := 0; i < 100; i++ {
		ip := net.ParseIP("2001:db8::")
		ip[8], ip[14], ip[15] = byte(i), byte(i>>8), byte(i)+2
		if l.allow(key(ip)) {
			t.Fatalf("rotated address %v in the same /64 allowed", ip)
		}
	}
	if !l.allow(key(net.ParseIP("2001:db8:0:1::1"))) {
		t.Fatal("address in another /64 refused")
	}
}

// fillDrained fills l with n sources k0..k(n-1), each drained to zero
// tokens (burst 1), so k0 is the least recently seen.
func fillDrained(t testing.TB, l *sourceLimiter, prefix string, n int) []string {
	t.Helper()
	keys := make([]string, n)
	for i := range keys {
		keys[i] = fmt.Sprintf("%s%d", prefix, i)
		if !l.allow(keys[i]) {
			t.Fatalf("first attempt from %s refused", keys[i])
		}
	}
	return keys
}

func TestSourceLimiter_FullTableOfDrainedBuckets(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	l := newSourceLimiter(1, 1, 4, clk.now)
	fillDrained(t, l, "s", 4)

	// A refused attempt marks s0 most recently seen; s1 is now the LRU.
	if l.allow("s0") {
		t.Fatal("drained s0 allowed")
	}
	// Expected order, least recently seen first.
	order := []string{"s1", "s2", "s3", "s0"}
	for round := 0; round < 8; round++ {
		n := fmt.Sprintf("n%d", round)
		if !l.allow(n) {
			t.Fatalf("round %d: new source %s refused", round, n)
		}
		if got := l.size(); got != 4 {
			t.Fatalf("round %d: size = %d, want 4", round, got)
		}
		lru := order[0]
		order = append(order[1:], n)
		if l.has(lru) {
			t.Fatalf("round %d: least recently seen %s still resident", round, lru)
		}
		for _, k := range order {
			if !l.has(k) {
				t.Fatalf("round %d: %s evicted, want only %s evicted", round, k, lru)
			}
		}
	}

	// A drained, recently refused source survives a new source's admission
	// with its bucket still empty (it is not handed a fresh burst). Probing
	// with allow reorders the table, so this runs on a fresh limiter.
	l2 := newSourceLimiter(1, 1, 4, clk.now)
	fillDrained(t, l2, "s", 4)
	l2.allow("s0")
	l2.allow("n0")
	if l2.allow("s0") {
		t.Fatal("drained s0 reset to a fresh burst by a new source's admission")
	}
}

func TestSourceLimiter_AdmissionDoesNotScanTable(t *testing.T) {
	for _, n := range []int{1 << 8, 1 << 16} {
		t.Run(fmt.Sprintf("size=%d", n), func(t *testing.T) {
			clk := &fakeClock{t: time.Unix(1000, 0)}
			l := newSourceLimiter(1, 1, n, clk.now)
			keys := fillDrained(t, l, "k", n)

			if !l.allow("new") {
				t.Fatal("new source refused")
			}
			if got := l.size(); got != n {
				t.Fatalf("size = %d, want %d", got, n)
			}
			if l.has(keys[0]) {
				t.Fatalf("least recently seen %s still resident", keys[0])
			}
			if !l.has("new") {
				t.Fatal("new source not resident")
			}
			if n <= 1<<8 {
				for _, k := range keys[1:] {
					if !l.has(k) {
						t.Fatalf("%s evicted, want only %s evicted", k, keys[0])
					}
				}
			}
			// No drained bucket was refilled or reset by the admission.
			if l.allow(keys[1]) {
				t.Fatalf("drained %s allowed after a new source's admission", keys[1])
			}
		})
	}
}

func BenchmarkSourceLimiter_NewSourceFullTable(b *testing.B) {
	for _, n := range []int{1024, 65536} {
		b.Run(fmt.Sprintf("size=%d", n), func(b *testing.B) {
			clk := &fakeClock{t: time.Unix(1000, 0)}
			l := newSourceLimiter(1, 1, n, clk.now)
			fillDrained(b, l, "k", n)
			keys := make([]string, b.N)
			for i := range keys {
				keys[i] = "n" + strconv.Itoa(i)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				l.allow(keys[i])
			}
		})
	}
}

func tcp(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000} }

func TestAdmitter_SourceThenPrefix(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	a, err := newAdmitter(PreAuthLimit{
		PerSourceRate: 1, PerSourceBurst: 1,
		PerPrefixRate: 1, PerPrefixBurst: 2,
	}, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	steps := []struct {
		addr net.Addr
		want error
	}{
		{tcp("198.51.100.1"), nil},
		{&net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 9}, ErrSourceRateLimited},
		// Refused on its source: the prefix still has one token.
		{tcp("198.51.100.2"), nil},
		{tcp("198.51.100.3"), ErrPrefixRateLimited},
		{tcp("198.51.101.1"), nil}, // another /24
		{tcp("::ffff:198.51.100.4"), ErrPrefixRateLimited},
	}
	for i, st := range steps {
		if err := a.Allow(st.addr); !errors.Is(err, st.want) {
			t.Fatalf("step %d Allow(%v) = %v, want %v", i, st.addr, err, st.want)
		}
	}
	clk.advance(time.Second)
	if err := a.Allow(tcp("198.51.100.5")); err != nil {
		t.Fatalf("after refill: %v", err)
	}
}

func TestAdmitter_IPv6PrefixAndBits(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	a, err := newAdmitter(PreAuthLimit{PerPrefixRate: 1, PerPrefixBurst: 1}, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Allow(tcp("2001:db8:1:1::1")); err != nil {
		t.Fatal(err)
	}
	// Same /48, another /64: shares the prefix bucket.
	if err := a.Allow(tcp("2001:db8:1:2::1")); !errors.Is(err, ErrPrefixRateLimited) {
		t.Fatalf("same /48 = %v, want ErrPrefixRateLimited", err)
	}
	if err := a.Allow(tcp("2001:db8:2::1")); err != nil {
		t.Fatalf("another /48 = %v", err)
	}

	narrow, err := newAdmitter(PreAuthLimit{PerPrefixRate: 1, PerPrefixBurst: 1, PrefixBits4: 32, PrefixBits6: 128}, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"} {
		if err := narrow.Allow(tcp(ip)); err != nil {
			t.Fatalf("host prefixes: Allow(%s) = %v", ip, err)
		}
	}

	var none *Admitter
	if err := none.Allow(tcp("192.0.2.1")); err != nil {
		t.Fatalf("nil Admitter refused: %v", err)
	}
	off, err := NewAdmitter(PreAuthLimit{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if err := off.Allow(tcp("192.0.2.1")); err != nil {
			t.Fatalf("zero limit refused: %v", err)
		}
	}
}

func TestPrefixKey(t *testing.T) {
	for _, tc := range []struct {
		addr   net.Addr
		b4, b6 int
		want   string
	}{
		{tcp("203.0.113.77"), 24, 48, "203.0.113.0/24"},
		{tcp("::ffff:203.0.113.77"), 16, 48, "203.0.0.0/16"},
		{&net.UDPAddr{IP: net.ParseIP("2001:db8:aa:bb::1"), Port: 1}, 24, 48, "2001:db8:aa::/48"},
		{tcp("2001:db8:aa:bb::1"), 24, 32, "2001:db8::/32"},
	} {
		if got := prefixKey(tc.addr, tc.b4, tc.b6); got != tc.want {
			t.Errorf("prefixKey(%v, %d, %d) = %q, want %q", tc.addr, tc.b4, tc.b6, got, tc.want)
		}
	}
}

func TestPreAuthLimit_Validate(t *testing.T) {
	if err := (PreAuthLimit{PerSourceRate: 1, PerPrefixRate: 2, PrefixBits4: 32, PrefixBits6: 128}).Validate(); err != nil {
		t.Fatalf("valid limit: %v", err)
	}
	for _, tc := range []struct {
		field string
		l     PreAuthLimit
	}{
		{"PerSourceRate", PreAuthLimit{PerSourceRate: -1}},
		{"PerSourceRate", PreAuthLimit{PerSourceRate: math.NaN()}},
		{"PerPrefixRate", PreAuthLimit{PerPrefixRate: math.Inf(1)}},
		{"PerPrefixRate", PreAuthLimit{PerPrefixRate: -0.5}},
		{"PrefixBits4", PreAuthLimit{PrefixBits4: 33}},
		{"PrefixBits4", PreAuthLimit{PrefixBits4: -1}},
		{"PrefixBits6", PreAuthLimit{PrefixBits6: 129}},
	} {
		var cerr *ConfigError
		if err := tc.l.Validate(); !errors.As(err, &cerr) || cerr.Field != tc.field {
			t.Errorf("Validate(%+v) = %v, want ConfigError on %s", tc.l, err, tc.field)
		}
		if _, err := NewAdmitter(tc.l); !errors.As(err, &cerr) {
			t.Errorf("NewAdmitter(%+v) = %v, want ConfigError", tc.l, err)
		}
	}
}
