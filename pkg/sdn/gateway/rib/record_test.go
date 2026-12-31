// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package rib

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// fakeClock moves only when a test advances it, and calls the timer that is
// due on the way.
type fakeClock struct {
	at    time.Duration
	due   time.Duration
	timer func()
}

func (c *fakeClock) now() time.Duration { return c.at }

func (c *fakeClock) after(d time.Duration, f func()) func() {
	c.due, c.timer = c.at+d, f
	return func() { c.timer = nil }
}

func (c *fakeClock) advanceTo(t time.Duration) {
	for c.timer != nil && c.due <= t {
		f := c.timer
		c.at, c.timer = c.due, nil
		f()
	}
	c.at = t
}

// restartTime and convergenceTime are the bounds of the tests' producers.
const (
	restartTime     = 120 * time.Second
	convergenceTime = 420 * time.Second
)

// kernelLife is one kernel, clock and record that several ribs see in turn.
type kernelLife struct {
	t     *testing.T
	nl    *fakeNetlink
	clock *fakeClock
	path  string
}

func newKernelLife(t *testing.T, at time.Duration) *kernelLife {
	t.Helper()
	return &kernelLife{t: t, nl: &fakeNetlink{}, clock: &fakeClock{at: at}, path: filepath.Join(t.TempDir(), "record.json")}
}

// startRIB starts a rib for BGP, as its process does after a crash too.
func (k *kernelLife) startRIB() *RIB {
	k.t.Helper()
	r := k.newRIB()
	require.NoError(k.t, r.Start())
	return r
}

func (k *kernelLife) newRIB() *RIB {
	k.t.Helper()
	cfg := configOf(BGP)
	cfg.RecordPath = k.path
	r, err := newRIB(cfg, k.nl, k.clock)
	require.NoError(k.t, err)
	return r
}

// crash ends a rib and drops its timer, as the end of its process does.
func (k *kernelLife) crash(r *RIB) {
	k.t.Helper()
	r.Close()
	require.Nil(k.t, k.clock.timer)
}

// synced starts a rib whose BGP producer sent prefixes and ended its sync.
func (k *kernelLife) synced(prefixes ...string) *RIB {
	k.t.Helper()
	r := k.startRIB()
	require.NoError(k.t, r.Register(BGP))
	k.send(r, prefixes...)
	require.NoError(k.t, r.EndOfSync(BGP))
	return r
}

func (k *kernelLife) send(r *RIB, prefixes ...string) {
	k.t.Helper()
	for _, prefix := range prefixes {
		_, err := r.AddRoutes(BGP, []Route{via(prefix, "192.0.2.1", false)}, nil)
		require.NoError(k.t, err)
	}
}

const other = "10.3.0.0/16"

// A producer that comes back and ends its sync keeps its routes, also when it
// does so later than the restart time after its loss.
func TestRib_ReconnectThenEndOfSyncAfterRestartTime(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	r := k.synced(dest)
	lost := k.clock.at
	require.NoError(t, r.Lost(BGP))
	assert.Equal(t, &ErrNotRegistered{Producer: BGP}, r.EndOfSync(BGP))

	k.clock.advanceTo(lost + restartTime - time.Second)
	require.NoError(t, r.Register(BGP))
	k.clock.advanceTo(lost + 2*restartTime)
	assert.Len(t, k.nl.held(dest), 1, "the recovery deadline ends at the registration")
	k.send(r, dest)
	require.NoError(t, r.EndOfSync(BGP))
	assert.Nil(t, k.clock.timer, "no deadline is in force in sync")

	k.clock.advanceTo(lost + 24*time.Hour)
	assert.Len(t, k.nl.held(dest), 1)
}

func TestRib_NoReconnectRemovedAtRecovery(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	r := k.synced(dest)
	lost := k.clock.at
	require.NoError(t, r.Lost(BGP))

	k.clock.advanceTo(lost + restartTime - time.Microsecond)
	assert.Len(t, k.nl.held(dest), 1)
	listed, err := r.ListRoutes()
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.True(t, listed[0].Stale)

	k.clock.advanceTo(lost + restartTime)
	assert.Empty(t, k.nl.held(dest))
	assert.Nil(t, k.clock.timer)
}

// A producer that registers after its recovery deadline finds its routes gone,
// also when the timer has not run yet, as after a suspend.
func TestRib_RegisterAfterALateTimer(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	r := k.synced(dest)
	require.NoError(t, r.Lost(BGP))
	k.clock.at += restartTime
	assert.Len(t, k.nl.held(dest), 1)
	require.NoError(t, r.Register(BGP))
	assert.Empty(t, k.nl.held(dest))
}

// The routes the producer repeated stay at the convergence deadline.
func TestRib_NoEndOfSyncRemovedAtConvergence(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	r := k.synced(dest, other)
	require.NoError(t, r.Lost(BGP))
	k.clock.advanceTo(k.clock.at + time.Minute)
	registered := k.clock.at
	require.NoError(t, r.Register(BGP))
	k.send(r, dest)

	k.clock.advanceTo(registered + convergenceTime - time.Microsecond)
	assert.Len(t, k.nl.held(other), 1)
	k.clock.advanceTo(registered + convergenceTime)
	assert.Empty(t, k.nl.held(other))
	assert.Len(t, k.nl.held(dest), 1)
}

// A producer lost again while it converges has a new restart time.
func TestRib_LostWhileConverging(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	r := k.synced(dest)
	require.NoError(t, r.Lost(BGP))
	require.NoError(t, r.Register(BGP))
	k.send(r, dest)
	k.clock.advanceTo(k.clock.at + time.Minute)
	lost := k.clock.at
	require.NoError(t, r.Lost(BGP))
	require.NoError(t, r.Lost(BGP), "the end of a session that is over")
	k.clock.advanceTo(lost + restartTime)
	assert.Empty(t, k.nl.held(dest), "the routes of the lost session are stale")
}

// A planned stop leaves nothing for a deadline to remove.
func TestRib_PlannedStopRemovesAtOnce(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	r := k.synced(dest)
	require.NoError(t, r.Stopped(BGP))
	assert.Empty(t, k.nl.held(dest))
	assert.Nil(t, k.clock.timer)
	assert.Equal(t, &ErrNotRegistered{Producer: BGP}, r.EndOfSync(BGP))
}

// What the kernel does not give up at a planned stop is tried again.
func TestRib_FailedDeleteIsTriedAgain(t *testing.T) {
	failure := errors.New("no buffer space")
	k := newKernelLife(t, time.Hour)
	r := k.synced(dest)
	k.nl.delErr = failure
	require.ErrorIs(t, r.Stopped(BGP), failure)
	k.clock.advanceTo(k.clock.at + 3*retryInterval)
	assert.Len(t, k.nl.held(dest), 1)

	k.nl.delErr = nil
	k.clock.advanceTo(k.clock.at + retryInterval)
	assert.Empty(t, k.nl.held(dest))
	assert.Nil(t, k.clock.timer)
}

func TestRetention_RibRestartsNeverExtend(t *testing.T) {
	t.Run("lost", func(t *testing.T) {
		k := newKernelLife(t, time.Hour)
		r := k.synced(dest)
		lost := k.clock.at
		require.NoError(t, r.Lost(BGP))
		for range 3 {
			k.crash(r)
			k.clock.advanceTo(k.clock.at + 30*time.Second)
			r = k.startRIB()
		}
		k.clock.advanceTo(lost + restartTime - time.Microsecond)
		assert.Len(t, k.nl.held(dest), 1)
		k.clock.advanceTo(lost + restartTime)
		assert.Empty(t, k.nl.held(dest))
	})
	t.Run("registered", func(t *testing.T) {
		k := newKernelLife(t, time.Hour)
		r := k.synced(dest)
		require.NoError(t, r.Lost(BGP))
		registered := k.clock.at
		require.NoError(t, r.Register(BGP))
		for range 3 {
			k.crash(r)
			k.clock.advanceTo(k.clock.at + 2*time.Minute)
			r = k.startRIB()
			require.NoError(t, r.Register(BGP))
		}
		k.clock.advanceTo(registered + convergenceTime - time.Microsecond)
		assert.Len(t, k.nl.held(dest), 1)
		k.clock.advanceTo(registered + convergenceTime)
		assert.Empty(t, k.nl.held(dest))
	})
	t.Run("longer bound in the configuration", func(t *testing.T) {
		k := newKernelLife(t, time.Hour)
		r := k.synced(dest)
		lost := k.clock.at
		require.NoError(t, r.Lost(BGP))
		k.crash(r)
		cfg := Config{Producers: []ProducerConfig{{Producer: BGP, RestartTime: time.Hour}}, RecordPath: k.path}
		r, err := newRIB(cfg, k.nl, k.clock)
		require.NoError(t, err)
		require.NoError(t, r.Start())
		k.clock.advanceTo(lost + restartTime)
		assert.Empty(t, k.nl.held(dest))
	})
}

// Rib's end is a loss of every producer that was in sync, counted from the
// next start: a second start before the deadline does not count again, and
// neither does a second attempt at a start that failed.
func TestRetention_StartTransitionAnchorsOnce(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	k.crash(k.synced(dest))
	k.clock.advanceTo(k.clock.at + time.Hour)
	first := k.clock.at

	failure := errors.New("no route netlink")
	k.nl.listErr = failure
	r := k.newRIB()
	require.ErrorIs(t, r.Start(), failure)
	k.clock.advanceTo(first + 30*time.Second)
	k.nl.listErr = nil
	require.NoError(t, r.Start())
	k.crash(r)
	k.clock.advanceTo(first + time.Minute)
	k.startRIB()

	k.clock.advanceTo(first + restartTime - time.Microsecond)
	assert.Len(t, k.nl.held(dest), 1)
	k.clock.advanceTo(first + restartTime)
	assert.Empty(t, k.nl.held(dest))
}

func TestRetention_PastDeadlineDeletedAtStart(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	r := k.synced(dest)
	k.nl.routes = append(k.nl.routes, inKernel(other, "192.0.2.9", unix.RTPROT_BIRD, 20))
	require.NoError(t, r.Lost(BGP))
	k.crash(r)
	k.clock.advanceTo(k.clock.at + restartTime)
	assert.Len(t, k.nl.held(dest), 1, "the routes stay while rib is down")

	k.startRIB()
	assert.Empty(t, k.nl.held(dest))
	assert.Len(t, k.nl.held(other), 1, "another program's route")
}

// The rules of a producer have the deadline of its routes.
func TestRetention_RulesGoAtTheDeadline(t *testing.T) {
	rule := Rule{Priority: 100, Table: 100, Src: netip.MustParsePrefix("10.9.0.0/16")}
	nl := &fakeNetlink{rules: []netlink.Rule{*ruleToKernel(rule, Tunnels)}}
	clk := &fakeClock{}
	r, err := newRIB(configOf(Tunnels), nl, clk)
	require.NoError(t, err)
	require.NoError(t, r.Start())
	clk.advanceTo(DefaultRestartTime - time.Microsecond)
	assert.Len(t, nl.rules, 1)
	clk.advanceTo(DefaultRestartTime)
	assert.Empty(t, nl.rules)
}

func TestRetention_RecordReadBackKeepsDeadline(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	r := k.synced()
	require.NoError(t, r.Lost(BGP))
	k.clock.advanceTo(k.clock.at + time.Minute + time.Microsecond)

	read := newRecord(k.path, r.configured)
	require.NoError(t, read.load(k.clock.at, r.logger))
	assert.Equal(t, retention{phase: phaseLost, anchor: time.Hour, deadline: time.Hour + restartTime}, read.entries[BGP])

	require.NoError(t, r.Register(BGP))
	registered := k.clock.at
	require.NoError(t, read.load(k.clock.at, r.logger))
	assert.Equal(t, retention{phase: phaseRegistered, anchor: registered, deadline: registered + convergenceTime}, read.entries[BGP])

	require.NoError(t, r.EndOfSync(BGP))
	require.NoError(t, read.load(k.clock.at, r.logger))
	assert.Equal(t, retention{phase: phaseInSync}, read.entries[BGP])

	left, err := os.ReadDir(filepath.Dir(k.path))
	require.NoError(t, err)
	assert.Len(t, left, 1, "no temporary file stays")
}

// A record rib cannot use counts its producers as lost at the start; one it
// cannot read or write fails the start, since the next would count anew.
func TestRetention_UnusableRecord(t *testing.T) {
	for name, content := range map[string]string{
		"not JSON":       `{`,
		"unknown phase":  `{"entries":{"bgp":{"phase":"gone","anchor_usec":1,"deadline_usec":2}}}`,
		"another boot":   `{"entries":{"bgp":{"phase":"lost","anchor_usec":7200000000,"deadline_usec":7320000000}}}`,
		"not configured": `{"entries":{"tunnels":{"phase":"lost","anchor_usec":1,"deadline_usec":2}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			k := newKernelLife(t, time.Hour)
			require.NoError(t, os.WriteFile(k.path, []byte(content), 0o600))
			r := k.startRIB()
			assert.Equal(t, map[Producer]retention{BGP: {phase: phaseLost, anchor: time.Hour, deadline: time.Hour + restartTime}}, r.record.entries)
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		k := newKernelLife(t, time.Hour)
		require.NoError(t, os.Mkdir(k.path, 0o700))
		var failed *ErrRetentionRecord
		require.ErrorAs(t, k.newRIB().Start(), &failed)
		assert.Equal(t, "read", failed.Op)
	})
	t.Run("no directory", func(t *testing.T) {
		k := newKernelLife(t, time.Hour)
		k.path = filepath.Join(filepath.Dir(k.path), "missing", "record.json")
		var failed *ErrRetentionRecord
		require.ErrorAs(t, k.newRIB().Start(), &failed)
		assert.Equal(t, "create", failed.Op)
	})
}

// A change that could not be written is written later, so a restart after it
// still finds the deadline.
func TestRetention_FailedWriteIsTriedAgain(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	r := k.synced(dest)
	dir := filepath.Dir(k.path)
	require.NoError(t, os.Rename(dir, dir+".away"))
	lost := k.clock.at
	require.NoError(t, r.Lost(BGP))
	require.NoError(t, os.Rename(dir+".away", dir))
	k.clock.advanceTo(lost + retryInterval)

	read := newRecord(k.path, r.configured)
	require.NoError(t, read.load(k.clock.at, r.logger))
	assert.Equal(t, lost+restartTime, read.entries[BGP].deadline)
}

func TestBootClock(t *testing.T) {
	c, err := newBootClock()
	require.NoError(t, err)
	before := c.now()
	assert.Positive(t, before)
	fired := make(chan struct{})
	c.after(time.Millisecond, func() { close(fired) })
	<-fired
	assert.GreaterOrEqual(t, c.now()-before, time.Millisecond)
	assert.Zero(t, before%time.Microsecond)
}
