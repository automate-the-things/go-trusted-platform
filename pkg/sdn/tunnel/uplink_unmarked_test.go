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

package tunnel

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// markedProtocol is the protocol number of the tunnels producer.
const markedProtocol = 240

// unmarkedKernel deletes and lists the way the kernel does: routes by family
// and table, and only an entry equal in every field is removed.
type unmarkedKernel struct {
	*mockNetlinkOps
	removed int
}

func (k *unmarkedKernel) RouteListFiltered(family int, filter *vnl.Route, _ uint64) ([]vnl.Route, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []vnl.Route
	for _, route := range k.routes {
		if route.Family == family && route.Table == filter.Table {
			out = append(out, route)
		}
	}
	return out, nil
}

func (k *unmarkedKernel) RouteDel(route *vnl.Route) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := range k.routes {
		if reflect.DeepEqual(k.routes[i], *route) {
			k.routes = append(k.routes[:i], k.routes[i+1:]...)
			k.removed++
			return nil
		}
	}
	return unix.ESRCH
}

func (k *unmarkedKernel) RuleDel(rule *vnl.Rule) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := range k.rules {
		if reflect.DeepEqual(k.rules[i], *rule) {
			k.rules = append(k.rules[:i], k.rules[i+1:]...)
			k.removed++
			return nil
		}
	}
	return unix.ENOENT
}

// markingOwner writes what it is given to the kernel with the producer's
// protocol number, and is refused a rule equal to one without it.
type markingOwner struct {
	*fakeRouteOwner
	kernel *unmarkedKernel
}

func (o *markingOwner) SyncRoutes(ctx context.Context, table int, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	if err := o.write(routes, rules); err != nil {
		return nil, err
	}
	return o.fakeRouteOwner.SyncRoutes(ctx, table, routes, rules)
}

func (o *markingOwner) AddRoutes(ctx context.Context, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	if err := o.write(routes, rules); err != nil {
		return nil, err
	}
	return o.fakeRouteOwner.AddRoutes(ctx, routes, rules)
}

func (o *markingOwner) write(routes []rib.Route, rules []rib.Rule) error {
	k := o.kernel
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, rule := range rules {
		marked := kernelRule(rule)
		marked.Protocol = markedProtocol
		held := false
		for i := range k.rules {
			if rulesEqual(&k.rules[i], marked) {
				if k.rules[i].Protocol != markedProtocol {
					return unix.EEXIST
				}
				held = true
			}
		}
		if !held {
			k.rules = append(k.rules, *marked)
		}
	}
	for _, route := range routes {
		gateway := net.IP(route.NextHops[0].Gateway.AsSlice())
		marked := vnl.Route{
			LinkIndex: 6, Table: route.Table, Dst: ipNet(route.Prefix), Gw: gateway, Family: family(gateway),
			Type: unix.RTN_UNICAST, Protocol: markedProtocol, Priority: 1,
		}
		held := false
		for i := range k.routes {
			held = held || reflect.DeepEqual(k.routes[i], marked)
		}
		if !held {
			k.routes = append(k.routes, marked)
		}
	}
	return nil
}

func mustNet(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, prefix, err := net.ParseCIDR(cidr)
	require.NoError(t, err)
	return prefix
}

// unmarkedEntries is what the version before rib left for attUplink and one
// pinned tunnel, as the kernel lists it.
func unmarkedEntries(t *testing.T) (routes []vnl.Route, rules []vnl.Rule) {
	t.Helper()
	routes = []vnl.Route{
		{LinkIndex: 6, Table: 101, Dst: mustNet(t, "0.0.0.0/0"), Gw: net.ParseIP("198.51.100.6"), Family: vnl.FAMILY_V4,
			Type: unix.RTN_UNICAST, Protocol: unix.RTPROT_BOOT},
		{LinkIndex: 6, Table: 101, Dst: mustNet(t, "::/0"), Gw: net.ParseIP("2001:db8::1"), Family: vnl.FAMILY_V6,
			Type: unix.RTN_UNICAST, Protocol: unix.RTPROT_BOOT, Priority: 1024},
	}
	rule := func(family, priority int, src, dst string) vnl.Rule {
		r := vnl.NewRule()
		r.Family, r.Priority, r.Table, r.Src = family, priority, 101, mustNet(t, src)
		if dst != "" {
			r.Dst = mustNet(t, dst)
		}
		return *r
	}
	rules = []vnl.Rule{
		rule(vnl.FAMILY_V4, 1000, "198.51.100.4/32", ""),
		rule(vnl.FAMILY_V6, 1000, "2001:db8::36/128", ""),
		rule(vnl.FAMILY_V4, 900, "198.51.100.4/32", "203.0.113.9/32"),
	}
	return routes, rules
}

// startUplink is one start of the tunnels' process against owner. It returns
// what the start logged.
func startUplink(t *testing.T, kernel *unmarkedKernel, owner *markingOwner) string {
	t.Helper()
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	producer := newRouteProducer(logger, owner)
	u := newUplinkManager(logger, kernel, producer)
	ctx := context.Background()
	require.NoError(t, u.EnsureUplink(ctx, attUplink()))
	require.NoError(t, u.BindTunnel(ctx, "isp-a", "gre1", "198.51.100.4", "203.0.113.9"))
	require.NoError(t, u.EndOfSync(ctx))
	return log.String()
}

// requireMarkedState requires the uplink's own entries, each once, and returns
// every other one.
func requireMarkedState(t *testing.T, kernel *unmarkedKernel) (routes []vnl.Route, rules []vnl.Rule) {
	t.Helper()
	markedRoutes, markedRules := 0, 0
	for _, route := range kernel.routes {
		if route.Protocol == markedProtocol {
			markedRoutes++
			continue
		}
		routes = append(routes, route)
	}
	for _, rule := range kernel.rules {
		if rule.Protocol == markedProtocol {
			markedRules++
			continue
		}
		rules = append(rules, rule)
	}
	require.Equal(t, 2, markedRoutes, "the uplink's default routes")
	require.Equal(t, 3, markedRules, "the uplink's source rules and the tunnel's pin")
	return routes, rules
}

func newUnmarkedKernel() (*unmarkedKernel, *markingOwner) {
	kernel := &unmarkedKernel{mockNetlinkOps: uplinkMock()}
	return kernel, &markingOwner{fakeRouteOwner: newFakeRouteOwner(), kernel: kernel}
}

// TestUplinkManager_RetiresUnmarkedEntries starts after a killed gateway of the
// version that marked nothing: its entries go, the marked ones take their
// place, and the next start removes nothing and logs nothing about them.
func TestUplinkManager_RetiresUnmarkedEntries(t *testing.T) {
	kernel, owner := newUnmarkedKernel()
	kernel.routes, kernel.rules = unmarkedEntries(t)

	startUplink(t, kernel, owner)
	routes, rules := requireMarkedState(t, kernel)
	assert.Empty(t, routes)
	assert.Empty(t, rules)
	assert.Equal(t, 5, kernel.removed)

	log := startUplink(t, kernel, owner)
	routes, rules = requireMarkedState(t, kernel)
	assert.Empty(t, routes)
	assert.Empty(t, rules)
	assert.Equal(t, 5, kernel.removed, "the second start removes nothing")
	assert.NotContains(t, log, "removed a")
	assert.NotContains(t, log, "it stays")
}

// TestUplinkManager_OperatorEntryStays holds an entry that differs from the
// earlier version's in one field: it stays over two starts, and each names it.
func TestUplinkManager_OperatorEntryStays(t *testing.T) {
	routeCases := map[string]func(*vnl.Route){
		"metric":           func(r *vnl.Route) { r.Priority = 50 },
		"next hop":         func(r *vnl.Route) { r.Gw = net.ParseIP("198.51.100.5") },
		"device":           func(r *vnl.Route) { r.LinkIndex = 7 },
		"protocol":         func(r *vnl.Route) { r.Protocol = unix.RTPROT_STATIC },
		"preferred source": func(r *vnl.Route) { r.Src = net.ParseIP("198.51.100.4") },
		"mtu":              func(r *vnl.Route) { r.MTU = 1400 },
	}
	for name, change := range routeCases {
		t.Run("route/"+name, func(t *testing.T) {
			kernel, owner := newUnmarkedKernel()
			old, _ := unmarkedEntries(t)
			change(&old[0])
			kernel.routes = []vnl.Route{old[0]}
			for range 2 {
				log := startUplink(t, kernel, owner)
				routes, _ := requireMarkedState(t, kernel)
				assert.Equal(t, []vnl.Route{old[0]}, routes)
				assert.Contains(t, log, "it stays")
				assert.Contains(t, log, old[0].Gw.String())
			}
			assert.Zero(t, kernel.removed)
		})
	}
	ruleCases := map[string]func(*vnl.Rule){
		"priority":  func(r *vnl.Rule) { r.Priority = 1001 },
		"source":    func(r *vnl.Rule) { r.Src = mustNet(t, "198.51.100.0/24") },
		"interface": func(r *vnl.Rule) { r.Priority, r.IifName = 1002, "eth7" },
	}
	for name, change := range ruleCases {
		t.Run("rule/"+name, func(t *testing.T) {
			kernel, owner := newUnmarkedKernel()
			_, old := unmarkedEntries(t)
			change(&old[0])
			kernel.rules = []vnl.Rule{old[0]}
			for range 2 {
				log := startUplink(t, kernel, owner)
				_, rules := requireMarkedState(t, kernel)
				assert.Equal(t, []vnl.Rule{old[0]}, rules)
				assert.Contains(t, log, "it stays")
				assert.Contains(t, log, old[0].Src.String())
			}
			assert.Zero(t, kernel.removed)
		})
	}

	t.Run("another table", func(t *testing.T) {
		kernel, owner := newUnmarkedKernel()
		oldRoutes, oldRules := unmarkedEntries(t)
		oldRoutes[0].Table, oldRules[0].Table = 150, 150
		kernel.routes, kernel.rules = []vnl.Route{oldRoutes[0]}, []vnl.Rule{oldRules[0]}
		log := startUplink(t, kernel, owner)
		routes, rules := requireMarkedState(t, kernel)
		assert.Equal(t, []vnl.Route{oldRoutes[0]}, routes)
		assert.Equal(t, []vnl.Rule{oldRules[0]}, rules)
		assert.NotContains(t, log, "it stays", "a table of no uplink is not the gateway's")
	})
}

// TestUnmarkedRule_EveryFieldCounts has the fields the kernel tells rules apart
// by besides those an uplink sets.
func TestUnmarkedRule_EveryFieldCounts(t *testing.T) {
	_, old := unmarkedEntries(t)
	want := old[0]
	require.True(t, unmarkedRule(want, want))
	for name, change := range map[string]func(*vnl.Rule){
		"protocol of ip(8)": func(r *vnl.Rule) { r.Protocol = unix.RTPROT_BOOT },
		"mark":              func(r *vnl.Rule) { r.Mark = 7 },
		"interface":         func(r *vnl.Rule) { r.IifName = "eth7" },
		"invert":            func(r *vnl.Rule) { r.Invert = true },
		"ip protocol":       func(r *vnl.Rule) { r.IPProto = unix.IPPROTO_UDP },
	} {
		held := want
		change(&held)
		assert.False(t, unmarkedRule(held, want), name)
	}
}

// TestUplinkManager_OwnRoutesStay is a process without rib: its entries have no
// mark either, and nothing of them is retired.
func TestUplinkManager_OwnRoutesStay(t *testing.T) {
	kernel := &unmarkedKernel{mockNetlinkOps: uplinkMock()}
	kernel.routes, kernel.rules = unmarkedEntries(t)
	u := newUplinkManagerWithOps(testLogger(), kernel)
	require.NoError(t, u.EnsureUplink(context.Background(), attUplink()))
	require.NoError(t, u.EndOfSync(context.Background()))
	assert.Zero(t, kernel.removed)
	assert.Len(t, kernel.rules, 3)
}
