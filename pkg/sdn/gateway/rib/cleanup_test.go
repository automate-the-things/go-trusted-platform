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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// tunnelsRestartTime is longer than the restart time of BGP.
const tunnelsRestartTime = 10 * time.Minute

// cleanupBoth runs the clean-up of a rib with both producers in a process of
// its own, and proves it leaves no timer.
func (k *kernelLife) cleanupBoth() error {
	k.t.Helper()
	cfg := configOf(BGP, Tunnels)
	cfg.Producers[1].RestartTime = tunnelsRestartTime
	cfg.RecordPath = k.path
	r, err := newRIB(cfg, k.nl, k.clock)
	require.NoError(k.t, err)
	defer r.Close()
	err = r.cleanup()
	assert.Nil(k.t, k.clock.timer)
	return err
}

// Each producer's routes and rules go at its own deadline, and what is not
// rib's stays.
func TestRetention_CleanupDeletesOnlyPastDeadline(t *testing.T) {
	const foreign = "10.9.0.0/16"
	k := newKernelLife(t, time.Hour)
	k.nl.routes = []netlink.Route{
		inKernel(dest, "192.0.2.1", protocolBGP, 20),
		inKernel(other, "192.0.2.3", protocolTunnels, 1),
		inKernel(foreign, "192.0.2.9", unix.RTPROT_STATIC, 5),
	}
	rule := Rule{Priority: 100, Table: 100, Src: netip.MustParsePrefix("10.4.0.0/16")}
	k.nl.rules = []netlink.Rule{*ruleToKernel(rule, Tunnels)}
	stopped := k.clock.at
	require.Error(t, k.cleanupBoth(), "the first run finds both producers lost now")
	assert.Len(t, k.nl.routes, 3)

	k.clock.advanceTo(stopped + restartTime)
	assert.Equal(t, []error{&ErrDeadlineToCome{Producer: Tunnels, Left: tunnelsRestartTime - restartTime}},
		joined(t, k.cleanupBoth()))
	assert.Empty(t, k.nl.held(dest))
	assert.Len(t, k.nl.held(other), 1)
	assert.Len(t, k.nl.rules, 1)

	k.clock.advanceTo(stopped + tunnelsRestartTime)
	require.NoError(t, k.cleanupBoth())
	assert.Empty(t, k.nl.held(other))
	assert.Empty(t, k.nl.rules)
	assert.Len(t, k.nl.held(foreign), 1)
	require.NoError(t, k.cleanupBoth(), "nothing is left for a second run")
}

// A crash while a route was replaced leaves two routes for one prefix. Each
// stays until its own producer's deadline, whichever comes first, and none is
// written.
func TestRetention_CleanupKeepsBothRoutesOfAPrefixUntilTheirDeadlines(t *testing.T) {
	ofBGP, ofTunnels := inKernel(dest, "192.0.2.1", protocolBGP, 20), inKernel(dest, "192.0.2.3", protocolTunnels, 1)
	for name, tc := range map[string]struct {
		bgp, tunnels time.Duration
		left         netlink.Route
		leftOf       Producer
	}{
		"the higher metric expires first": {bgp: time.Minute, tunnels: 5 * time.Minute, left: ofTunnels, leftOf: Tunnels},
		"the lower metric expires first":  {bgp: 5 * time.Minute, tunnels: time.Minute, left: ofBGP, leftOf: BGP},
	} {
		t.Run(name, func(t *testing.T) {
			k := newKernelLife(t, time.Hour)
			k.nl.routes = []netlink.Route{ofBGP, ofTunnels}
			clean := func() error {
				cfg := Config{RecordPath: k.path, Producers: []ProducerConfig{
					{Producer: BGP, RestartTime: tc.bgp}, {Producer: Tunnels, RestartTime: tc.tunnels},
				}}
				r, err := newRIB(cfg, k.nl, k.clock)
				require.NoError(t, err)
				defer r.Close()
				return r.cleanup()
			}
			stopped := k.clock.at
			var toCome *ErrDeadlineToCome
			require.ErrorAs(t, clean(), &toCome)
			assert.Equal(t, []netlink.Route{ofBGP, ofTunnels}, k.nl.routes, "no deadline has passed")

			k.clock.advanceTo(stopped + time.Minute)
			assert.Equal(t, []error{&ErrDeadlineToCome{Producer: tc.leftOf, Left: 4 * time.Minute}}, joined(t, clean()))
			assert.Equal(t, []netlink.Route{tc.left}, k.nl.routes, "the other route is as it was")

			k.clock.advanceTo(stopped + 5*time.Minute)
			require.NoError(t, clean())
			assert.Empty(t, k.nl.routes)
		})
	}
}

func TestRetention_CleanupFailsWhileADeadlineIsToCome(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	r := k.synced(dest)
	require.NoError(t, r.Lost(BGP))
	lost := k.clock.at
	k.crash(r)

	for _, passed := range []time.Duration{30 * time.Second, 75 * time.Second} {
		k.clock.advanceTo(lost + passed)
		err := k.newRIB().cleanup()
		var toCome *ErrDeadlineToCome
		require.ErrorAs(t, err, &toCome)
		assert.Equal(t, &ErrDeadlineToCome{Producer: BGP, Left: restartTime - passed}, toCome)
		assert.Len(t, k.nl.held(dest), 1)
	}
	assert.ErrorContains(t, k.newRIB().cleanup(), `"bgp" stay until their deadline, 45s from now`)

	k.clock.advanceTo(lost + restartTime)
	require.NoError(t, k.newRIB().cleanup())
	assert.Empty(t, k.nl.held(dest))
}

// A failed delete is returned, and the other producer's routes still go.
func TestRetention_CleanupReturnsAFailedDelete(t *testing.T) {
	k := newKernelLife(t, time.Hour)
	k.nl.routes = []netlink.Route{inKernel(dest, "192.0.2.1", protocolBGP, 20)}
	rule := Rule{Priority: 100, Table: 100, Src: netip.MustParsePrefix("10.4.0.0/16")}
	k.nl.rules = []netlink.Rule{*ruleToKernel(rule, Tunnels)}
	require.Error(t, k.cleanupBoth())
	k.clock.advanceTo(k.clock.at + tunnelsRestartTime)

	k.nl.delErr = errors.New("no buffer space")
	require.ErrorIs(t, k.cleanupBoth(), k.nl.delErr)
	assert.Empty(t, k.nl.rules, "the rule of the producer after the failed one")
	assert.Len(t, k.nl.held(dest), 1)

	k.nl.delErr = nil
	require.NoError(t, k.cleanupBoth())
	assert.Empty(t, k.nl.routes)
}

// Start takes such a record for an empty one; the clean-up touches nothing.
func TestRetention_CleanupRefusesARecordItCannotRead(t *testing.T) {
	for name, content := range map[string]string{
		"not JSON":      `{"entries":`,
		"unknown phase": `{"entries":{"bgp":{"phase":"gone","anchor_usec":1,"deadline_usec":2}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			k := newKernelLife(t, time.Hour)
			k.nl.routes = []netlink.Route{inKernel(dest, "192.0.2.1", protocolBGP, 20)}
			require.NoError(t, os.WriteFile(k.path, []byte(content), 0o600))
			var unreadable *ErrRetentionRecord
			require.ErrorAs(t, k.newRIB().cleanup(), &unreadable)
			assert.Equal(t, "decode", unreadable.Op)
			assert.Len(t, k.nl.routes, 1)
			kept, err := os.ReadFile(k.path)
			require.NoError(t, err)
			assert.Equal(t, content, string(kept))
		})
	}
}

// joined returns the errors err was joined from.
func joined(t *testing.T, err error) []error {
	t.Helper()
	list, ok := err.(interface{ Unwrap() []error })
	require.True(t, ok, "%v", err)
	return list.Unwrap()
}
