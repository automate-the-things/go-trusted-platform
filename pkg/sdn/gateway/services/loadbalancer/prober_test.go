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

package loadbalancer

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// fakeConn is a no-op net.Conn returned by the fake dialer.
type fakeConn struct{ net.Conn }

func (fakeConn) Close() error { return nil }

// proberHarness drives the prober state machine directly (probeAll) without
// the ticker loop, using a scripted dialer.
type proberHarness struct {
	prober *prober

	mu          sync.Mutex
	reachable   map[string]bool
	refuse      error // returned by the transition callback
	transitions []struct {
		target  probeTarget
		healthy bool
	}
}

func newProberHarness(rise, fall int, targets []probeTarget) *proberHarness {
	h := &proberHarness{reachable: make(map[string]bool)}
	h.prober = newProber(proberConfig{
		Interval: time.Hour,
		Timeout:  time.Millisecond,
		Rise:     rise,
		Fall:     fall,
		Logger:   slog.Default(),
	}, func() []probeTarget { return targets }, func(_ context.Context, target probeTarget, healthy bool) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.transitions = append(h.transitions, struct {
			target  probeTarget
			healthy bool
		}{target, healthy})
		return h.refuse
	})
	h.prober.dial = func(network, address string, timeout time.Duration) (net.Conn, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.reachable[address] {
			return fakeConn{}, nil
		}
		return nil, errors.New("connection refused")
	}
	return h
}

func (h *proberHarness) setReachable(addr string, up bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reachable[addr] = up
}

func (h *proberHarness) transitionCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.transitions)
}

func (h *proberHarness) lastTransition() (probeTarget, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	last := h.transitions[len(h.transitions)-1]
	return last.target, last.healthy
}

func testTarget() probeTarget {
	return probeTarget{
		vip:     vipKey{proto: ProtocolTCP, addr: netip.MustParseAddr("198.19.100.10"), port: 443},
		backend: netip.MustParseAddrPort("198.18.1.5:8443"),
	}
}

func TestProberFallThenRise(t *testing.T) {
	target := testTarget()
	h := newProberHarness(2, 3, []probeTarget{target})
	ctx := context.Background()

	// Backend down: no transition until Fall (3) consecutive failures.
	h.prober.probeAll(ctx)
	h.prober.probeAll(ctx)
	if h.transitionCount() != 0 {
		t.Fatalf("transition before Fall reached: %d", h.transitionCount())
	}
	h.prober.probeAll(ctx)
	if h.transitionCount() != 1 {
		t.Fatalf("transitions = %d, want 1 after Fall failures", h.transitionCount())
	}
	if _, healthy := h.lastTransition(); healthy {
		t.Fatal("expected unhealthy transition")
	}

	// Additional failures do not re-fire.
	h.prober.probeAll(ctx)
	if h.transitionCount() != 1 {
		t.Fatalf("repeated failure re-fired transition: %d", h.transitionCount())
	}

	// Recovery: no transition until Rise (2) consecutive successes.
	h.setReachable(target.backend.String(), true)
	h.prober.probeAll(ctx)
	if h.transitionCount() != 1 {
		t.Fatalf("transition before Rise reached: %d", h.transitionCount())
	}
	h.prober.probeAll(ctx)
	if h.transitionCount() != 2 {
		t.Fatalf("transitions = %d, want 2 after Rise successes", h.transitionCount())
	}
	if _, healthy := h.lastTransition(); !healthy {
		t.Fatal("expected healthy transition")
	}
}

// TestProberRetriesARefusedTransition: a health change the switch refuses is
// made by the next probe that agrees with it, in both directions.
func TestProberRetriesARefusedTransition(t *testing.T) {
	ctx := context.Background()
	deps, _, _, groups := testDeps(testVIP())
	svc := startService(t, deps)
	target := testTarget()
	h := newProberHarness(2, 3, []probeTarget{target})
	h.prober.transition = svc.applyProbeResult
	groupID := svc.vips[target.vip].groupID
	refuse := func(err error) {
		groups.mu.Lock()
		defer groups.mu.Unlock()
		groups.modErr = err
	}
	expect := func(step string, want int) {
		t.Helper()
		if got := groups.bucketCount(groupID); got != want {
			t.Fatalf("%s: buckets = %d, want %d", step, got, want)
		}
	}

	refuse(errors.New("switch is unreachable"))
	for range 4 {
		h.prober.probeAll(ctx)
	}
	expect("removal refused", 2)
	refuse(nil)
	h.prober.probeAll(ctx)
	expect("removal tried again", 1)

	h.setReachable(target.backend.String(), true)
	refuse(errors.New("switch is unreachable"))
	for range 3 {
		h.prober.probeAll(ctx)
	}
	expect("return refused", 1)
	refuse(nil)
	h.prober.probeAll(ctx)
	expect("return tried again", 2)
}

// TestProberForgetsARefusedTransitionThatNoLongerHolds: a backend that
// answers again after a refused removal starts its failure count over.
func TestProberForgetsARefusedTransitionThatNoLongerHolds(t *testing.T) {
	target := testTarget()
	h := newProberHarness(2, 3, []probeTarget{target})
	h.refuse = errors.New("switch is unreachable")
	ctx := context.Background()
	for range 3 {
		h.prober.probeAll(ctx)
	}
	h.setReachable(target.backend.String(), true)
	h.prober.probeAll(ctx)
	h.setReachable(target.backend.String(), false)
	h.prober.probeAll(ctx)
	h.prober.probeAll(ctx)
	if got := h.transitionCount(); got != 1 {
		t.Fatalf("transitions = %d, want the refused one only", got)
	}
}

func TestProberFlappingResetsCounters(t *testing.T) {
	target := testTarget()
	h := newProberHarness(2, 3, []probeTarget{target})
	ctx := context.Background()

	// Two failures, one success, two failures: counters reset on the
	// success, so no transition fires.
	h.prober.probeAll(ctx)
	h.prober.probeAll(ctx)
	h.setReachable(target.backend.String(), true)
	h.prober.probeAll(ctx)
	h.setReachable(target.backend.String(), false)
	h.prober.probeAll(ctx)
	h.prober.probeAll(ctx)
	if h.transitionCount() != 0 {
		t.Fatalf("flapping fired a transition: %d", h.transitionCount())
	}
	// The third consecutive failure fires.
	h.prober.probeAll(ctx)
	if h.transitionCount() != 1 {
		t.Fatalf("transitions = %d, want 1", h.transitionCount())
	}
}

func TestProberPrunesRemovedTargets(t *testing.T) {
	target := testTarget()
	targets := []probeTarget{target}
	var mu sync.Mutex
	h := &proberHarness{reachable: make(map[string]bool)}
	h.prober = newProber(proberConfig{
		Interval: time.Hour,
		Timeout:  time.Millisecond,
		Rise:     2,
		Fall:     3,
		Logger:   slog.Default(),
	}, func() []probeTarget {
		mu.Lock()
		defer mu.Unlock()
		return targets
	}, func(context.Context, probeTarget, bool) error { return nil })
	h.prober.dial = func(string, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("down")
	}

	ctx := context.Background()
	h.prober.probeAll(ctx)
	h.prober.mu.Lock()
	if len(h.prober.state) != 1 {
		t.Fatalf("state entries = %d, want 1", len(h.prober.state))
	}
	h.prober.mu.Unlock()

	mu.Lock()
	targets = nil
	mu.Unlock()
	h.prober.probeAll(ctx)
	h.prober.mu.Lock()
	defer h.prober.mu.Unlock()
	if len(h.prober.state) != 0 {
		t.Fatalf("stale state entries = %d, want 0", len(h.prober.state))
	}
}

func TestProberRunStopsOnCancel(t *testing.T) {
	h := newProberHarness(1, 1, nil)
	h.prober.cfg.Interval = time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		h.prober.run(ctx)
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("prober did not stop on context cancellation")
	}
}

func TestProberRunProbesOnTick(t *testing.T) {
	target := testTarget()
	probed := make(chan struct{}, 1)
	p := newProber(proberConfig{
		Interval: time.Millisecond,
		Timeout:  time.Millisecond,
		Rise:     1,
		Fall:     1,
		Logger:   slog.Default(),
	}, func() []probeTarget { return []probeTarget{target} }, func(context.Context, probeTarget, bool) error { return nil })
	p.dial = func(string, string, time.Duration) (net.Conn, error) {
		select {
		case probed <- struct{}{}:
		default:
		}
		return fakeConn{}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		p.run(ctx)
		close(done)
	}()

	select {
	case <-probed:
	case <-time.After(5 * time.Second):
		t.Fatal("prober never probed")
	}
	cancel()
	<-done
}

// TestServiceProbeTargetsExcludesUDP verifies the service only schedules
// TCP backends for probing.
func TestServiceProbeTargetsExcludesUDP(t *testing.T) {
	udpVIP := VIP{
		Address:  netip.MustParseAddr("198.19.100.20"),
		Port:     53,
		Protocol: ProtocolUDP,
		Backends: []Backend{{Address: netip.MustParseAddr("198.18.1.9"), Port: 53}},
	}
	deps, _, _, _ := testDeps(testVIP(), udpVIP)
	svc := startService(t, deps)

	targets := svc.probeTargets()
	if len(targets) != 2 {
		t.Fatalf("targets = %d, want 2 (TCP backends only)", len(targets))
	}
	for _, target := range targets {
		if target.vip.proto != ProtocolTCP {
			t.Errorf("UDP backend scheduled for probing: %+v", target)
		}
	}
}

// TestProber_DialsAnIPv6Backend: the probe targets of an IPv6 VIP are dialed
// with the address in brackets, and only the backend that answers stays
// healthy.
func TestProber_DialsAnIPv6Backend(t *testing.T) {
	deps, _, _, _ := testDeps(ipv6.vip())
	svc := startService(t, deps)
	h := newProberHarness(1, 1, svc.probeTargets())
	h.setReachable("[2001:db8:18:1::5]:8443", true)

	h.prober.probeAll(context.Background())
	if got := h.transitionCount(); got != 1 {
		t.Fatalf("transitions = %d, want the unreachable backend's only", got)
	}
	target, healthy := h.lastTransition()
	if healthy || target.backend != netip.MustParseAddrPort("[2001:db8:18:1::6]:8443") {
		t.Errorf("transition = %v healthy=%v, want [2001:db8:18:1::6]:8443 unhealthy", target.backend, healthy)
	}

	// The backend returns once it answers.
	h.setReachable("[2001:db8:18:1::6]:8443", true)
	h.prober.probeAll(context.Background())
	if got := h.transitionCount(); got != 2 {
		t.Fatalf("transitions = %d, want the backend's return as the second", got)
	}
	target, healthy = h.lastTransition()
	if !healthy || target.backend != netip.MustParseAddrPort("[2001:db8:18:1::6]:8443") {
		t.Errorf("transition = %v healthy=%v, want [2001:db8:18:1::6]:8443 healthy", target.backend, healthy)
	}
}

// TestServiceProbeTransitionRebuildsGroup exercises the full path from a
// probe transition callback into the select group rebuild.
func TestServiceProbeTransitionRebuildsGroup(t *testing.T) {
	deps, _, _, groups := testDeps(testVIP())
	svc := startService(t, deps)

	status, err := svc.GetVIP(ProtocolTCP, netip.MustParseAddrPort("198.19.100.10:443"))
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}

	target := probeTarget{
		vip:     vipKey{proto: ProtocolTCP, addr: netip.MustParseAddr("198.19.100.10"), port: 443},
		backend: netip.MustParseAddrPort("198.18.1.5:8443"),
	}
	if err := svc.applyProbeResult(context.Background(), target, false); err != nil {
		t.Fatalf("applyProbeResult() = %v", err)
	}
	if got := groups.bucketCount(status.GroupID); got != 1 {
		t.Errorf("bucket count = %d, want 1 after probe demotion", got)
	}

	// Unknown targets are swallowed (VIP may have been removed between
	// snapshot and transition).
	if err := svc.applyProbeResult(context.Background(), probeTarget{
		vip:     vipKey{proto: ProtocolTCP, addr: netip.MustParseAddr("198.19.9.9"), port: 1},
		backend: netip.MustParseAddrPort("198.18.1.5:8443"),
	}, false); err != nil {
		t.Fatalf("applyProbeResult() on a removed VIP = %v, want nil", err)
	}
}
