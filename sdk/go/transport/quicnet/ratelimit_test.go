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
