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

package rib

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// fakeNetlink is the kernel's routing state: an exclusive add refuses a taken
// table, prefix and metric, a replace takes it from whoever holds it, and a
// delete matches the protocol number and, for IPv4, the scope.
type fakeNetlink struct {
	routes []netlink.Route
	rules  []netlink.Rule
	links  []string
	// interrupted is how many reads the kernel reports as interrupted.
	interrupted int
	listErr     error
	delErr      error
	watchErr    error
	// asleep keeps the watcher of the notices from being woken, so what is
	// sent waits until something else reads it.
	asleep bool
	// notices is what the kernel tells the RIB that watches it.
	notices *fakeWatch
}

func (f *fakeNetlink) at(r *netlink.Route) int {
	return slices.IndexFunc(f.routes, func(o netlink.Route) bool {
		return o.Table == r.Table && prefixOf(&o) == prefixOf(r) && o.Priority == r.Priority
	})
}

func (f *fakeNetlink) RouteListFiltered(family int, _ *netlink.Route, _ uint64) ([]netlink.Route, error) {
	if f.interrupted > 0 {
		f.interrupted--
		return nil, netlink.ErrDumpInterrupted
	}
	var out []netlink.Route
	for _, r := range f.routes {
		if familyOf(prefixOf(&r).Addr()) == family {
			out = append(out, r)
		}
	}
	return out, f.listErr
}

func (f *fakeNetlink) RouteAdd(r *netlink.Route) error {
	if f.at(r) >= 0 {
		return unix.EEXIST
	}
	f.routes = append(f.routes, *r)
	return nil
}

func (f *fakeNetlink) RouteReplace(r *netlink.Route) error {
	if i := f.at(r); i >= 0 {
		f.routes[i] = *r
		return nil
	}
	return f.RouteAdd(r)
}

func (f *fakeNetlink) RouteDel(r *netlink.Route) error {
	if f.delErr != nil {
		return f.delErr
	}
	i := f.at(r)
	if i < 0 || f.routes[i].Protocol != r.Protocol {
		return unix.ESRCH
	}
	if prefixOf(r).Addr().Is4() && r.Scope != netlink.SCOPE_NOWHERE && r.Scope != f.routes[i].Scope {
		return unix.ESRCH
	}
	f.routes = slices.Delete(f.routes, i, i+1)
	return nil
}

func (f *fakeNetlink) RuleList(int) ([]netlink.Rule, error) { return slices.Clone(f.rules), nil }

func (f *fakeNetlink) RuleAdd(r *netlink.Rule) error {
	f.rules = append(f.rules, *r)
	return nil
}

func (f *fakeNetlink) RuleDel(r *netlink.Rule) error {
	for i, o := range f.rules {
		if o.Protocol == r.Protocol && o.Priority == r.Priority && o.Table == r.Table && o.Src.String() == r.Src.String() {
			f.rules = slices.Delete(f.rules, i, i+1)
			return nil
		}
	}
	return unix.ENOENT
}

func (f *fakeNetlink) LinkByName(name string) (netlink.Link, error) {
	i := slices.Index(f.links, name)
	if i < 0 {
		return nil, unix.ENODEV
	}
	return f.LinkByIndex(i + 1)
}

func (f *fakeNetlink) LinkByIndex(index int) (netlink.Link, error) {
	if index < 1 || index > len(f.links) {
		return nil, unix.ENODEV
	}
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: f.links[index-1], Index: index}}, nil
}

// held lists the kernel's routes to prefix as "protocol/metric via gateway".
func (f *fakeNetlink) held(prefix string) [][3]string {
	var out [][3]string
	for i := range f.routes {
		if r := &f.routes[i]; prefixOf(r).String() == prefix {
			out = append(out, [3]string{r.Protocol.String(), itoa(r.Priority), r.Gw.String()})
		}
	}
	return out
}

func itoa(n int) string { return netlink.RouteProtocol(n).String() }

func via(prefix, gateway string, internal bool) Route {
	return Route{
		Table: MainTable, Prefix: netip.MustParsePrefix(prefix), Internal: internal,
		NextHops: []NextHop{{Gateway: netip.MustParseAddr(gateway)}},
	}
}

// inKernel is a route as the kernel holds it.
func inKernel(prefix, gateway string, protocol, metric int) netlink.Route {
	return netlink.Route{
		Table: MainTable, Dst: ipNet(netip.MustParsePrefix(prefix)), Priority: metric,
		Protocol: netlink.RouteProtocol(protocol), Gw: netip.MustParseAddr(gateway).AsSlice(),
	}
}

func hold(protocol, metric int, gateway string) [3]string {
	return [3]string{netlink.RouteProtocol(protocol).String(), itoa(metric), gateway}
}

// configOf configures the producers with the default bounds and a record that
// lives in memory.
func configOf(producers ...Producer) Config {
	var cfg Config
	for _, p := range producers {
		cfg.Producers = append(cfg.Producers, ProducerConfig{Producer: p})
	}
	return cfg
}

func started(t *testing.T, nl *fakeNetlink, configured ...Producer) *RIB {
	t.Helper()
	r, err := newRIB(configOf(configured...), nl, &fakeClock{})
	require.NoError(t, err)
	require.NoError(t, r.Start())
	for _, p := range configured {
		require.NoError(t, r.Register(p))
	}
	return r
}

const dest = "10.1.0.0/16"

func destKey() RouteKey { return RouteKey{Table: MainTable, Prefix: netip.MustParsePrefix(dest)} }

func TestRib_InstallsTheLowestDistance(t *testing.T) {
	nl := &fakeNetlink{}
	r := started(t, nl, Tunnels, BGP)

	missing, err := r.AddRoutes(BGP, []Route{via(dest, "192.0.2.1", true)}, nil)
	require.NoError(t, err)
	assert.Empty(t, missing)
	assert.Equal(t, [][3]string{hold(protocolBGP, 200, "192.0.2.1")}, nl.held(dest))

	// The same route from an external peer takes the internal one's place.
	_, err = r.AddRoutes(BGP, []Route{via(dest, "192.0.2.2", false)}, nil)
	require.NoError(t, err)
	assert.Equal(t, [][3]string{hold(protocolBGP, 20, "192.0.2.2")}, nl.held(dest))

	_, err = r.AddRoutes(Tunnels, []Route{via(dest, "192.0.2.3", false)}, nil)
	require.NoError(t, err)
	assert.Equal(t, [][3]string{hold(protocolTunnels, 1, "192.0.2.3")}, nl.held(dest))

	// A better route is there: the producer learns its route is not in.
	missing, err = r.AddRoutes(BGP, []Route{via(dest, "192.0.2.4", false)}, nil)
	require.NoError(t, err)
	require.Len(t, missing, 1)
	assert.Contains(t, missing[0].Reason, "lower distance")
	assert.Equal(t, [][3]string{hold(protocolTunnels, 1, "192.0.2.3")}, nl.held(dest))

	// The next best is installed once the best is withdrawn.
	require.NoError(t, r.WithdrawRoutes(Tunnels, []RouteKey{destKey()}, nil))
	assert.Equal(t, [][3]string{hold(protocolBGP, 20, "192.0.2.4")}, nl.held(dest))
}

func TestRib_AdoptsByProtocol(t *testing.T) {
	const foreign, other = "10.2.0.0/16", "10.3.0.0/16"
	nl := &fakeNetlink{interrupted: 1, routes: []netlink.Route{
		inKernel(dest, "192.0.2.1", protocolBGP, 200),
		inKernel(other, "192.0.2.1", protocolBGP, 20),
		// What a rib that died between two writes leaves.
		inKernel(other, "192.0.2.3", protocolTunnels, 1),
		inKernel(foreign, "192.0.2.9", unix.RTPROT_BIRD, 20),
	}}
	r := started(t, nl, Tunnels, BGP)

	listed, err := r.ListRoutes()
	require.NoError(t, err)
	require.Len(t, listed, 3)
	assert.Equal(t, RouteStatus{Producer: BGP, Route: via(dest, "192.0.2.1", true), Installed: true, Stale: true}, listed[0])
	assert.Equal(t, Tunnels, listed[1].Producer)
	assert.True(t, listed[1].Installed)
	assert.False(t, listed[2].Installed)
	assert.Equal(t, [][3]string{hold(protocolTunnels, 1, "192.0.2.3")}, nl.held(other))

	// A route sent again stays; one that was not goes at EndOfSync.
	_, err = r.AddRoutes(BGP, []Route{via(dest, "192.0.2.1", true)}, nil)
	require.NoError(t, err)
	require.NoError(t, r.EndOfSync(BGP))
	require.NoError(t, r.EndOfSync(Tunnels))
	assert.Len(t, nl.held(dest), 1)
	assert.Empty(t, nl.held(other))
	assert.Len(t, nl.held(foreign), 1)
}

// A route without a gateway has link scope in the kernel.
func TestRib_WithdrawsARouteWithoutAGateway(t *testing.T) {
	nl := &fakeNetlink{links: []string{"gre-b"}}
	r := started(t, nl, Tunnels)
	route := Route{Table: MainTable, Prefix: netip.MustParsePrefix(dest), NextHops: []NextHop{{Interface: "gre-b"}}}
	_, err := r.AddRoutes(Tunnels, []Route{route}, nil)
	require.NoError(t, err)
	require.Len(t, nl.held(dest), 1)

	require.NoError(t, r.WithdrawRoutes(Tunnels, []RouteKey{destKey()}, nil))
	assert.Empty(t, nl.held(dest))
}

func TestRib_RemovesUnconfiguredProtocolAtStart(t *testing.T) {
	const kept = "10.2.0.0/16"
	rule := Rule{Priority: 100, Table: 100, Src: netip.MustParsePrefix("192.0.2.7/32")}
	nl := &fakeNetlink{
		routes: []netlink.Route{
			inKernel(dest, "192.0.2.1", protocolTunnels, 1),
			inKernel(kept, "192.0.2.1", protocolBGP, 20),
			inKernel(dest, "192.0.2.9", unix.RTPROT_STATIC, 5),
		},
		rules: []netlink.Rule{*ruleToKernel(rule, Tunnels), {Priority: 32766, Table: MainTable, Protocol: unix.RTPROT_KERNEL}},
	}
	started(t, nl, BGP)

	assert.Equal(t, [][3]string{hold(unix.RTPROT_STATIC, 5, "192.0.2.9")}, nl.held(dest))
	assert.Len(t, nl.held(kept), 1)
	require.Len(t, nl.rules, 1)
	assert.Equal(t, 32766, nl.rules[0].Priority)
}

func TestRib_NeverReplacesAForeignRoute(t *testing.T) {
	foreign := inKernel(dest, "192.0.2.9", unix.RTPROT_BIRD, 20)
	nl := &fakeNetlink{routes: []netlink.Route{foreign}}
	r := started(t, nl, BGP)

	missing, err := r.AddRoutes(BGP, []Route{via(dest, "192.0.2.1", false)}, nil)
	require.NoError(t, err)
	require.Len(t, missing, 1)
	assert.Equal(t, ErrForeignRoute.Error(), missing[0].Reason)
	assert.Equal(t, []netlink.Route{foreign}, nl.routes)

	require.NoError(t, r.WithdrawRoutes(BGP, []RouteKey{destKey()}, nil))
	assert.Equal(t, []netlink.Route{foreign}, nl.routes)
}

func TestRib_ReplacesItsOwnRoute(t *testing.T) {
	nl := &fakeNetlink{links: []string{"eth0", "eth1"}}
	r := started(t, nl, BGP)
	_, err := r.AddRoutes(BGP, []Route{via(dest, "192.0.2.1", false)}, nil)
	require.NoError(t, err)

	multi := via(dest, "192.0.2.2", false)
	multi.NextHops = append(multi.NextHops, NextHop{Gateway: netip.MustParseAddr("192.0.2.3"), Interface: "eth1"})
	missing, err := r.AddRoutes(BGP, []Route{multi}, nil)
	require.NoError(t, err)
	assert.Empty(t, missing)
	require.Len(t, nl.routes, 1)
	require.Len(t, nl.routes[0].MultiPath, 2)
	assert.Equal(t, 2, nl.routes[0].MultiPath[1].LinkIndex)
}

func TestRib_SyncReplacesOneTableOfOneProducer(t *testing.T) {
	const table = 100
	nl := &fakeNetlink{links: []string{"wg0"}}
	r := started(t, nl, Tunnels, BGP)
	inTable := func(prefix string) Route {
		return Route{Table: table, Prefix: netip.MustParsePrefix(prefix), NextHops: []NextHop{{Interface: "wg0"}}}
	}
	ruleFrom := func(src string) Rule {
		return Rule{Priority: 100, Table: table, Src: netip.MustParsePrefix(src)}
	}
	_, err := r.AddRoutes(BGP, []Route{via(dest, "192.0.2.1", false)}, nil)
	require.NoError(t, err)
	_, err = r.AddRoutes(Tunnels, []Route{via("10.9.0.0/16", "192.0.2.1", false)}, nil)
	require.NoError(t, err)
	_, err = r.SyncRoutes(Tunnels, table, []Route{inTable("0.0.0.0/0"), inTable("::/0")}, []Rule{ruleFrom("192.0.2.7/32")})
	require.NoError(t, err)

	missing, err := r.SyncRoutes(Tunnels, table, []Route{inTable("0.0.0.0/0")}, []Rule{ruleFrom("192.0.2.8/32")})
	require.NoError(t, err)
	assert.Empty(t, missing)
	assert.Len(t, nl.held("0.0.0.0/0"), 1)
	assert.Empty(t, nl.held("::/0"))
	assert.Len(t, nl.held(dest), 1, "another producer's route")
	assert.Len(t, nl.held("10.9.0.0/16"), 1, "another table's route")
	require.Len(t, nl.rules, 1)
	assert.Equal(t, "192.0.2.8/32", nl.rules[0].Src.String())
	assert.Equal(t, uint8(protocolTunnels), nl.rules[0].Protocol)
}

// TestRib_CloseLeavesTheRoutesAndRefuses proves a closed rib leaves its
// routes in the kernel for the next start and refuses every later call.
func TestRib_CloseLeavesTheRoutesAndRefuses(t *testing.T) {
	nl := &fakeNetlink{}
	r := started(t, nl, Tunnels)
	route := Route{Table: MainTable, Prefix: netip.MustParsePrefix(dest), NextHops: []NextHop{{Gateway: netip.MustParseAddr("192.0.2.1")}}}
	_, err := r.AddRoutes(Tunnels, []Route{route}, nil)
	require.NoError(t, err)
	before := len(nl.routes)
	require.NotZero(t, before)

	r.Close()
	require.Len(t, nl.routes, before)
	require.ErrorIs(t, r.Register(Tunnels), ErrNotStarted)
	_, err = r.SyncRoutes(Tunnels, MainTable, nil, nil)
	require.ErrorIs(t, err, ErrNotStarted)
	_, err = r.AddRoutes(Tunnels, []Route{route}, nil)
	require.ErrorIs(t, err, ErrNotStarted)
	require.ErrorIs(t, r.WithdrawRoutes(Tunnels, []RouteKey{{Table: MainTable, Prefix: route.Prefix}}, nil), ErrNotStarted)
	require.ErrorIs(t, r.EndOfSync(Tunnels), ErrNotStarted)
	_, err = r.ListRoutes()
	require.ErrorIs(t, err, ErrNotStarted)
	require.Len(t, nl.routes, before, "a refused call wrote nothing")
}

func TestRib_RefusesBeforeStartAndRegister(t *testing.T) {
	r, err := newRIB(configOf(BGP), &fakeNetlink{}, &fakeClock{})
	require.NoError(t, err)
	require.ErrorIs(t, r.Register(BGP), ErrNotStarted)
	_, err = r.ListRoutes()
	require.ErrorIs(t, err, ErrNotStarted)

	require.NoError(t, r.Start())
	var unregistered *ErrNotRegistered
	_, err = r.AddRoutes(BGP, nil, nil)
	require.ErrorAs(t, err, &unregistered)
	require.ErrorAs(t, r.WithdrawRoutes(BGP, nil, nil), &unregistered)
	require.ErrorAs(t, r.EndOfSync(BGP), &unregistered)

	var unknown *ErrUnknownProducer
	require.ErrorAs(t, r.Register(Tunnels), &unknown)
	_, err = newRIB(configOf("ospf"), &fakeNetlink{}, &fakeClock{})
	require.ErrorAs(t, err, &unknown)
}

func TestRib_KernelFailures(t *testing.T) {
	failure := errors.New("no buffer")
	r, err := newRIB(configOf(BGP), &fakeNetlink{listErr: failure}, &fakeClock{})
	require.NoError(t, err)
	require.ErrorIs(t, r.Start(), failure)
	r, err = newRIB(configOf(BGP), &fakeNetlink{interrupted: dumpAttempts}, &fakeClock{})
	require.NoError(t, err)
	require.ErrorIs(t, r.Start(), netlink.ErrDumpInterrupted)

	nl := &fakeNetlink{}
	r = started(t, nl, BGP)
	_, err = r.AddRoutes(BGP, []Route{via(dest, "192.0.2.1", false)}, nil)
	require.NoError(t, err)
	nl.delErr = failure
	require.ErrorIs(t, r.WithdrawRoutes(BGP, []RouteKey{destKey()}, nil), failure)
	// The route is still held, so the withdrawal can be sent again.
	nl.delErr = nil
	require.NoError(t, r.WithdrawRoutes(BGP, []RouteKey{destKey()}, nil))
	assert.Empty(t, nl.routes)

	gone := via(dest, "192.0.2.1", false)
	gone.NextHops[0].Interface = "eth9"
	missing, err := r.AddRoutes(BGP, []Route{gone}, nil)
	require.NoError(t, err)
	require.Len(t, missing, 1)
	assert.Contains(t, missing[0].Reason, "interface eth9")
}

func TestRib_RefusesInvalidRequestsWhole(t *testing.T) {
	edit := func(change func(*Route)) []Route {
		route := via("10.4.0.0/16", "192.0.2.1", false)
		change(&route)
		return []Route{via(dest, "192.0.2.1", false), route}
	}
	src := netip.MustParsePrefix("192.0.2.7/32")
	cases := map[string]struct {
		producer Producer
		routes   []Route
		rules    []Rule
	}{
		"host bits":        {BGP, edit(func(r *Route) { r.Prefix = netip.MustParsePrefix("10.4.0.1/16") }), nil},
		"no prefix":        {BGP, edit(func(r *Route) { r.Prefix = netip.Prefix{} }), nil},
		"named twice":      {BGP, edit(func(r *Route) { r.Prefix = netip.MustParsePrefix(dest) }), nil},
		"bgp table":        {BGP, edit(func(r *Route) { r.Table = 100 }), nil},
		"local table":      {Tunnels, edit(func(r *Route) { r.Table = unix.RT_TABLE_LOCAL }), nil},
		"internal tunnel":  {Tunnels, edit(func(r *Route) { r.Internal = true }), nil},
		"no next hop":      {BGP, edit(func(r *Route) { r.NextHops = nil }), nil},
		"empty next hop":   {BGP, edit(func(r *Route) { r.NextHops = []NextHop{{}} }), nil},
		"other family":     {BGP, edit(func(r *Route) { r.NextHops[0].Gateway = netip.MustParseAddr("2001:db8::1") }), nil},
		"bgp rule":         {BGP, nil, []Rule{{Priority: 100, Table: 100, Src: src}}},
		"rule for all":     {Tunnels, nil, []Rule{{Priority: 100, Table: 100}}},
		"rule priority":    {Tunnels, nil, []Rule{{Priority: 0, Table: 100, Src: src}}},
		"rule local table": {Tunnels, nil, []Rule{{Priority: 100, Table: unix.RT_TABLE_LOCAL, Src: src}}},
		"rule families":    {Tunnels, nil, []Rule{{Priority: 100, Table: 100, Src: src, Dst: netip.MustParsePrefix("2001:db8::/32")}}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			nl := &fakeNetlink{}
			r := started(t, nl, Tunnels, BGP)
			_, err := r.AddRoutes(tc.producer, tc.routes, tc.rules)
			var invalid *ErrInvalidRoute
			require.ErrorAs(t, err, &invalid)
			assert.Empty(t, nl.routes)
			assert.Empty(t, nl.rules)
		})
	}
	r := started(t, &fakeNetlink{}, Tunnels)
	_, err := r.SyncRoutes(Tunnels, 100, []Route{via(dest, "192.0.2.1", false)}, nil)
	var invalid *ErrInvalidRoute
	require.ErrorAs(t, err, &invalid)
}
