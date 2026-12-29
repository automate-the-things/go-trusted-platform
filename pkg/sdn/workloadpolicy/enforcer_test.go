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

package workloadpolicy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ct"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

var errSwitch = errors.New("refused by the switch")

// fakeSwitch is one bridge: a flow replaces the flow of its table, priority
// and match, and a refused batch leaves the flow mods before the refused one,
// as a real switch does. A method the enforcer must not use panics.
type fakeSwitch struct {
	policy.FlowController
	t *testing.T

	flows   map[string]zoneflows.FlowRule
	batches [][]zoneflows.FlowRule

	// refuse is the number of batches still to be refused, after half of
	// their flow mods.
	refuse int

	deleteFlowErr, statsErr, deleteCookieErr error
}

func newFakeSwitch(t *testing.T) *fakeSwitch {
	return &fakeSwitch{t: t, flows: make(map[string]zoneflows.FlowRule)}
}

func (s *fakeSwitch) InstallFlows(bridge string, rules []zoneflows.FlowRule) error {
	require.Equal(s.t, testPort().Bridge, bridge)
	s.batches = append(s.batches, rules)
	n := len(rules)
	if s.refuse > 0 {
		n /= 2
	}
	for _, r := range rules[:n] {
		match, err := ovs.CanonicalMatch(r.Match)
		require.NoError(s.t, err)
		s.flows[fmt.Sprintf("%d/%d/%s", r.Table, r.Priority, match)] = r
	}
	if s.refuse > 0 {
		s.refuse--
		return errSwitch
	}
	return nil
}

func (s *fakeSwitch) DeleteFlow(_, match string) error {
	if s.deleteFlowErr != nil {
		return s.deleteFlowErr
	}
	var table int
	var cookie, mask uint64
	_, err := fmt.Sscanf(match, "table=%d,cookie=0x%x/0x%x", &table, &cookie, &mask)
	require.NoError(s.t, err, match)
	s.deleteWhere(func(r zoneflows.FlowRule, c uint64) bool { return r.Table == table && c&mask == cookie&mask })
	return nil
}

func (s *fakeSwitch) GetFlowStats(ctx context.Context, _, _ string) ([]*ovs.Flow, error) {
	if err := errors.Join(ctx.Err(), s.statsErr); err != nil {
		return nil, err
	}
	var out []*ovs.Flow
	for _, r := range s.flows {
		out = append(out, &ovs.Flow{Cookie: r.Cookie})
	}
	return out, nil
}

func (s *fakeSwitch) DeleteFlowsByCookie(ctx context.Context, _ string, cookie, mask uint64) error {
	if err := errors.Join(ctx.Err(), s.deleteCookieErr); err != nil {
		return err
	}
	s.deleteWhere(func(_ zoneflows.FlowRule, c uint64) bool { return c&mask == cookie&mask })
	return nil
}

func (s *fakeSwitch) deleteWhere(del func(zoneflows.FlowRule, uint64) bool) {
	maps.DeleteFunc(s.flows, func(_ string, r zoneflows.FlowRule) bool {
		cookie, err := strconv.ParseUint(r.Cookie, 0, 64)
		require.NoError(s.t, err)
		return del(r, cookie)
	})
}

// plain returns flows without their cookies.
func plain(flows []zoneflows.FlowRule) []zoneflows.FlowRule {
	out := make([]zoneflows.FlowRule, 0, len(flows))
	for _, f := range flows {
		f.Cookie = ""
		out = append(out, f)
	}
	return out
}

// assertPolicies checks that the switch has the flows of the policies, and
// no other.
func (s *fakeSwitch) assertPolicies(zones *ct.ZoneAllocator, policies ...PortPolicy) {
	s.t.Helper()
	var want, got []zoneflows.FlowRule
	for _, p := range policies {
		zone, ok := zones.Lookup(zoneOwner, keyOf(p.Port).String())
		require.True(s.t, ok, "port %d has no conntrack zone", p.Port.OFPort)
		flows, err := Compile(p, zoneflows.TerminalNormal, zone, testCookie)
		require.NoError(s.t, err)
		want = append(want, flows...)
	}
	for _, f := range s.flows {
		got = append(got, f)
	}
	assert.ElementsMatch(s.t, plain(want), plain(got))
}

func allowFrom(port PortRef, prefix string) PortPolicy {
	return PortPolicy{Port: port, Rules: []Rule{{
		Direction: Ingress, Peers: peers(prefix), Protocol: ProtocolTCP, Ports: PortRange{First: 443, Last: 443},
	}}}
}

func denyOnly(port PortRef) PortPolicy {
	return PortPolicy{Port: port}
}

func otherPort() PortRef {
	p := testPort()
	p.OFPort, p.MAC[5] = 6, 0x06
	p.IPv4, p.IPv6 = p.IPv4.Next(), p.IPv6.Next()
	return p
}

// newTestEnforcer returns an enforcer that has admitted policies.
func newTestEnforcer(t *testing.T, policies ...PortPolicy) (*Enforcer, *fakeSwitch, *ct.ZoneAllocator) {
	t.Helper()
	sw, zones := newFakeSwitch(t), ct.NewZoneAllocator(nil)
	e := NewEnforcer(sw, zones, sw)
	for _, p := range policies {
		require.NoError(t, e.Admit(context.Background(), p, zoneflows.TerminalNormal))
	}
	return e, sw, zones
}

func TestEnforcer_AdmitOneTransaction(t *testing.T) {
	ctx := context.Background()
	p := allowFrom(testPort(), "192.0.2.9/32")

	t.Run("deny and allow flows in one batch", func(t *testing.T) {
		_, sw, zones := newTestEnforcer(t, p)
		require.Len(t, sw.batches, 1)
		assert.Len(t, sw.batches[0], len(sw.flows))
		sw.assertPolicies(zones, p)
	})

	t.Run("each port has its own cookie owner", func(t *testing.T) {
		_, sw, zones := newTestEnforcer(t, p, denyOnly(otherPort()))
		sw.assertPolicies(zones, p, denyOnly(otherPort()))
		owners := make(map[uint64]bool)
		for _, batch := range sw.batches {
			cookie, err := strconv.ParseUint(batch[0].Cookie, 0, 64)
			require.NoError(t, err)
			assert.Equal(t, CookieOwner, cookie&cookieOwnerMask)
			owners[cookie&ovs.OwnerCookieMask] = true
		}
		assert.Len(t, owners, 2)
	})

	t.Run("the flows of an earlier process are swept", func(t *testing.T) {
		_, sw, _ := newTestEnforcer(t, allowFrom(testPort(), "192.0.2.8/32"))
		zones := ct.NewZoneAllocator(nil)
		require.NoError(t, NewEnforcer(sw, zones, sw).Admit(ctx, p, zoneflows.TerminalNormal))
		sw.assertPolicies(zones, p)
	})

	t.Run("another instance at the port number replaces the first", func(t *testing.T) {
		e, sw, zones := newTestEnforcer(t, p)
		next := otherPort()
		next.OFPort = testPort().OFPort
		require.NoError(t, e.Admit(ctx, denyOnly(next), zoneflows.TerminalNormal))
		sw.assertPolicies(zones, denyOnly(next))
		assert.Equal(t, ErrPortNotAdmitted{Port: testPort()}, e.Close(ctx, testPort()))
		sw.assertPolicies(zones, denyOnly(next))
	})

	t.Run("a MAC address of another admitted port is refused", func(t *testing.T) {
		e, sw, zones := newTestEnforcer(t, p)
		twin := otherPort()
		twin.MAC = testPort().MAC
		assert.Equal(t, ErrMACInUse{Port: twin, OFPort: 5}, e.Admit(ctx, denyOnly(twin), zoneflows.TerminalNormal))
		sw.assertPolicies(zones, p)

		require.NoError(t, e.Close(ctx, testPort()))
		assert.NoError(t, e.Admit(ctx, denyOnly(twin), zoneflows.TerminalNormal))
	})

	t.Run("an invalid port installs nothing", func(t *testing.T) {
		e, sw, zones := newTestEnforcer(t)
		var invalid ErrInvalidPort
		assert.ErrorAs(t, e.Admit(ctx, PortPolicy{}, zoneflows.TerminalNormal), &invalid)
		assert.ErrorAs(t, e.Close(ctx, PortRef{}), &invalid)
		assert.Empty(t, sw.batches)
		assert.Empty(t, zones.Snapshot())
	})
}

func TestEnforcer_InstallFailureRemovesPortFlows(t *testing.T) {
	ctx := context.Background()
	other := allowFrom(otherPort(), "192.0.2.9/32")
	p := allowFrom(testPort(), "192.0.2.9/32")

	for name, tc := range map[string]struct {
		policy PortPolicy
		fail   func(*fakeSwitch)
		target any
	}{
		"refused batch": {p, func(s *fakeSwitch) { s.refuse = 1 }, new(ErrFlowInstall)},
		"failed sweep":  {p, func(s *fakeSwitch) { s.statsErr = errSwitch }, new(ErrFlowInstall)},
		"invalid rule":  {PortPolicy{Port: testPort(), Rules: []Rule{{}}}, func(*fakeSwitch) {}, new(ErrInvalidRule)},
	} {
		t.Run(name, func(t *testing.T) {
			e, sw, zones := newTestEnforcer(t, other)
			tc.fail(sw)
			// The attach's context has ended: the flows go all the same.
			ended, cancel := context.WithCancel(ctx)
			cancel()
			assert.ErrorAs(t, e.Admit(ended, tc.policy, zoneflows.TerminalNormal), tc.target)
			sw.assertPolicies(zones, other)
			assert.Len(t, zones.Snapshot(), 1, "the zone is given back")
			assert.Equal(t, ErrPortNotAdmitted{Port: testPort()}, e.Replace(ctx, p, zoneflows.TerminalNormal))

			sw.statsErr = nil
			require.NoError(t, e.Admit(ctx, p, zoneflows.TerminalNormal))
			sw.assertPolicies(zones, other, p)
		})
	}

	t.Run("the cause is reported", func(t *testing.T) {
		e, sw, _ := newTestEnforcer(t)
		sw.refuse = 1
		err := e.Admit(ctx, p, zoneflows.TerminalNormal)
		assert.ErrorIs(t, err, errSwitch)
		assert.ErrorContains(t, err, `port 5 on bridge "br-test"`)
	})

	t.Run("a failed removal keeps the zone", func(t *testing.T) {
		e, sw, zones := newTestEnforcer(t)
		sw.refuse, sw.deleteCookieErr = 1, errors.New("no removal")
		err := e.Admit(ctx, p, zoneflows.TerminalNormal)
		assert.ErrorIs(t, err, errSwitch)
		assert.ErrorIs(t, err, sw.deleteCookieErr)
		assert.Len(t, zones.Snapshot(), 1)
	})

	t.Run("a closed port keeps its deny flows", func(t *testing.T) {
		e, sw, zones := newTestEnforcer(t, p)
		require.NoError(t, e.Close(ctx, testPort()))
		sw.refuse = 1
		var install ErrFlowInstall
		assert.ErrorAs(t, e.Admit(ctx, p, zoneflows.TerminalNormal), &install)
		sw.assertPolicies(zones, denyOnly(testPort()))
	})
}

func TestEnforcer_ReplaceFailureLeavesDenyOnly(t *testing.T) {
	ctx := context.Background()
	other := allowFrom(otherPort(), "192.0.2.9/32")
	before := allowFrom(testPort(), "192.0.2.9/32")
	after := allowFrom(testPort(), "192.0.2.10/32")

	t.Run("success replaces the allow flows", func(t *testing.T) {
		e, sw, zones := newTestEnforcer(t, other, before)
		require.NoError(t, e.Replace(ctx, after, zoneflows.TerminalNormal))
		sw.assertPolicies(zones, other, after)
	})

	for name, tc := range map[string]struct {
		policy PortPolicy
		refuse int
		target any
	}{
		"refused batch": {after, 1, new(ErrFlowInstall)},
		"invalid rule":  {PortPolicy{Port: testPort(), Rules: []Rule{{}}}, 0, new(ErrInvalidRule)},
	} {
		t.Run(name, func(t *testing.T) {
			e, sw, zones := newTestEnforcer(t, other, before)
			sw.refuse = tc.refuse
			assert.ErrorAs(t, e.Replace(ctx, tc.policy, zoneflows.TerminalNormal), tc.target)
			sw.assertPolicies(zones, other, denyOnly(testPort()))

			require.NoError(t, e.Replace(ctx, after, zoneflows.TerminalNormal), "the port is still admitted")
			sw.assertPolicies(zones, other, after)
		})
	}

	t.Run("no verdict is left when the deny flows are refused too", func(t *testing.T) {
		e, sw, _ := newTestEnforcer(t, before)
		sw.refuse = 2
		assert.ErrorIs(t, e.Replace(ctx, after, zoneflows.TerminalNormal), errSwitch)
		for _, f := range sw.flows {
			assert.NotEqual(t, TableVerdict, f.Table, "%+v", f)
		}
		assert.NotEmpty(t, sw.flows, "the port is still steered to its tables")
	})

	t.Run("a port that is not admitted as given", func(t *testing.T) {
		e, sw, zones := newTestEnforcer(t, before)
		moved := testPort()
		moved.MAC[5] = 0x77
		for _, port := range []PortRef{otherPort(), moved} {
			assert.Equal(t, ErrPortNotAdmitted{Port: port}, e.Replace(ctx, denyOnly(port), zoneflows.TerminalNormal))
		}
		sw.assertPolicies(zones, before)
	})
}

func TestEnforcer_CloseLeavesDenyOnly(t *testing.T) {
	ctx := context.Background()
	other := allowFrom(otherPort(), "192.0.2.9/32")
	p := allowFrom(testPort(), "192.0.2.9/32")

	t.Run("admitted port", func(t *testing.T) {
		e, sw, zones := newTestEnforcer(t, other, p)
		require.NoError(t, e.Close(ctx, testPort()))
		sw.assertPolicies(zones, other, denyOnly(testPort()))

		assert.Equal(t, ErrPortNotAdmitted{Port: testPort()}, e.Replace(ctx, p, zoneflows.TerminalNormal),
			"only Admit opens a closed port")
		sw.assertPolicies(zones, other, denyOnly(testPort()))

		require.NoError(t, e.Admit(ctx, p, zoneflows.TerminalNormal))
		sw.assertPolicies(zones, other, p)
	})

	t.Run("port of an earlier process", func(t *testing.T) {
		_, sw, _ := newTestEnforcer(t, p)
		zones := ct.NewZoneAllocator(nil)
		require.NoError(t, NewEnforcer(sw, zones, sw).Close(ctx, testPort()))
		sw.assertPolicies(zones, denyOnly(testPort()))
	})

	t.Run("a failed close can be repeated", func(t *testing.T) {
		e, sw, zones := newTestEnforcer(t, p)
		sw.deleteFlowErr, sw.statsErr = errors.New("no delete"), errors.New("no stats")
		err := e.Close(ctx, testPort())
		assert.ErrorIs(t, err, sw.deleteFlowErr)
		assert.ErrorIs(t, err, sw.statsErr)

		sw.deleteFlowErr, sw.statsErr = nil, nil
		require.NoError(t, e.Close(ctx, testPort()))
		sw.assertPolicies(zones, denyOnly(testPort()))
	})
}
