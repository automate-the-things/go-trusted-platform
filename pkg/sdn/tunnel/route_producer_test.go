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
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// fakeRouteOwner holds the set of one producer the way rib does: a call needs
// a registration, and a registration ends with its session.
type fakeRouteOwner struct {
	mu         sync.Mutex
	changed    chan struct{}
	session    uint64 // 0 while the owner is away
	next       uint64
	registered bool
	routes     map[rib.RouteKey]rib.Route
	rules      map[rib.Rule]struct{}
	// left is what an earlier process of the producer installed.
	left   map[rib.RouteKey]struct{}
	calls  []string
	fail   map[string]error
	reason map[netip.Prefix]string // why a prefix is not installed

	// kernelRoutes and kernelRules are what the kernel has. The kernel keeps
	// them over a restart of the owner.
	kernelRoutes map[rib.RouteKey]rib.Route
	kernelRules  map[rib.Rule]struct{}
	// readOnly makes the kernel ignore what the owner writes.
	readOnly bool
	// readErr is why the kernel cannot be read.
	readErr error
	// readers counts the open kernel readers.
	readers int
}

func newFakeRouteOwner() *fakeRouteOwner {
	return &fakeRouteOwner{
		changed: make(chan struct{}), session: 1, next: 1,
		routes: make(map[rib.RouteKey]rib.Route), rules: make(map[rib.Rule]struct{}),
		left: make(map[rib.RouteKey]struct{}), fail: make(map[string]error), reason: make(map[netip.Prefix]string),
		kernelRoutes: make(map[rib.RouteKey]rib.Route), kernelRules: make(map[rib.Rule]struct{}),
	}
}

// restart replaces the owner by one that knows no route and no producer.
func (f *fakeRouteOwner) restart() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes, f.rules = make(map[rib.RouteKey]rib.Route), make(map[rib.Rule]struct{})
	f.calls = nil
	f.openLocked()
}

func (f *fakeRouteOwner) openLocked() {
	f.next++
	f.session, f.registered = f.next, false
	close(f.changed)
	f.changed = make(chan struct{})
}

func (f *fakeRouteOwner) goAway() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.session, f.registered = 0, false
}

func (f *fakeRouteOwner) comeBack() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.openLocked()
}

func (f *fakeRouteOwner) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fakeRouteOwner) callLocked(name string) error {
	f.calls = append(f.calls, name)
	if f.session == 0 {
		return fmt.Errorf("%w: connection refused", ErrRouteOwnerUnavailable)
	}
	if err := f.fail[name]; err != nil {
		return err
	}
	if name != "Register" && !f.registered {
		return &rib.ErrNotRegistered{Producer: rib.Tunnels}
	}
	return nil
}

func (f *fakeRouteOwner) WaitSession(ctx context.Context, after uint64) (uint64, error) {
	for {
		f.mu.Lock()
		session, changed := f.session, f.changed
		f.mu.Unlock()
		if session > after {
			return session, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-changed:
		}
	}
}

func (f *fakeRouteOwner) Register(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.callLocked("Register"); err != nil {
		return err
	}
	f.registered = true
	return nil
}

func (f *fakeRouteOwner) SyncRoutes(_ context.Context, table int, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.callLocked("SyncRoutes"); err != nil {
		return nil, err
	}
	for key := range f.routes {
		if key.Table == table {
			delete(f.routes, key)
			if !slices.ContainsFunc(routes, func(route rib.Route) bool { return routeKey(route) == key }) {
				delete(f.kernelRoutes, key)
			}
		}
	}
	for rule := range f.rules {
		if rule.Table == table && !slices.Contains(rules, rule) {
			delete(f.rules, rule)
			delete(f.kernelRules, rule)
		}
	}
	return f.addLocked(routes, rules), nil
}

func (f *fakeRouteOwner) AddRoutes(_ context.Context, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.callLocked("AddRoutes"); err != nil {
		return nil, err
	}
	return f.addLocked(routes, rules), nil
}

func (f *fakeRouteOwner) addLocked(routes []rib.Route, rules []rib.Rule) []rib.RouteStatus {
	var missing []rib.RouteStatus
	for _, route := range routes {
		f.routes[routeKey(route)] = route
		delete(f.left, routeKey(route))
		if reason, ok := f.reason[route.Prefix]; ok {
			missing = append(missing, rib.RouteStatus{Producer: rib.Tunnels, Route: route, Reason: reason})
		} else if !f.readOnly {
			f.kernelRoutes[routeKey(route)] = route
		}
	}
	for _, rule := range rules {
		// Like rib, the owner does not write a rule it has already.
		if _, held := f.rules[rule]; !held && !f.readOnly {
			f.kernelRules[rule] = struct{}{}
		}
		f.rules[rule] = struct{}{}
	}
	return missing
}

func (f *fakeRouteOwner) WithdrawRoutes(_ context.Context, keys []rib.RouteKey, rules []rib.Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.callLocked("WithdrawRoutes"); err != nil {
		return err
	}
	for _, key := range keys {
		delete(f.routes, key)
		delete(f.kernelRoutes, key)
	}
	for _, rule := range rules {
		delete(f.rules, rule)
		delete(f.kernelRules, rule)
	}
	return nil
}

// openKernel returns a reader of the kernel the owner writes to.
func (f *fakeRouteOwner) openKernel() (kernelReader, error) {
	f.set(func() { f.readers++ })
	return &fakeKernel{owner: f}, nil
}

// kernelState is what the kernel has.
func (f *fakeRouteOwner) kernelState() (routes []rib.Route, rules []rib.Rule) {
	f.mu.Lock()
	defer f.mu.Unlock()
	has := routeSet{routes: f.kernelRoutes, rules: f.kernelRules}
	return has.sortedRoutes(), has.sortedRules()
}

// fakeKernel reads the kernel of a fakeRouteOwner the way netlink does.
type fakeKernel struct{ owner *fakeRouteOwner }

func (k *fakeKernel) RuleList(fam int) ([]vnl.Rule, error) {
	k.owner.mu.Lock()
	defer k.owner.mu.Unlock()
	var out []vnl.Rule
	for rule := range k.owner.kernelRules {
		if kernel := kernelRule(rule); kernel.Family == fam {
			out = append(out, *kernel)
		}
	}
	return out, k.owner.readErr
}

func (k *fakeKernel) RouteListFiltered(fam int, filter *vnl.Route, _ uint64) ([]vnl.Route, error) {
	k.owner.mu.Lock()
	defer k.owner.mu.Unlock()
	var out []vnl.Route
	for key, route := range k.owner.kernelRoutes {
		if key.Table != filter.Table || family(key.Prefix.Addr().AsSlice()) != fam {
			continue
		}
		kernel := vnl.Route{Table: key.Table, Gw: route.NextHops[0].Gateway.AsSlice()}
		if key.Prefix.Bits() != 0 {
			kernel.Dst = ipNet(key.Prefix)
		}
		out = append(out, kernel)
	}
	return out, k.owner.readErr
}

func (k *fakeKernel) Close() { k.owner.set(func() { k.owner.readers-- }) }

func (f *fakeRouteOwner) EndOfSync(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.callLocked("EndOfSync"); err != nil {
		return err
	}
	clear(f.left)
	return nil
}

func (f *fakeRouteOwner) state() (routes []rib.Route, rules []rib.Rule, calls []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	held := routeSet{routes: f.routes, rules: f.rules}
	return held.sortedRoutes(), held.sortedRules(), append([]string(nil), f.calls...)
}

// attRoutes and attRules are the whole policy routing of attUplink.
func attRoutes() []rib.Route {
	return []rib.Route{
		{Table: 101, Prefix: netip.MustParsePrefix("0.0.0.0/0"), NextHops: []rib.NextHop{{Gateway: netip.MustParseAddr("198.51.100.6"), Interface: "eth6"}}},
		{Table: 101, Prefix: netip.MustParsePrefix("::/0"), NextHops: []rib.NextHop{{Gateway: netip.MustParseAddr("2001:db8::1"), Interface: "eth6"}}},
	}
}

func attRules() []rib.Rule {
	return []rib.Rule{
		{Priority: 1000, Table: 101, Src: netip.MustParsePrefix("198.51.100.4/32")},
		{Priority: 1000, Table: 101, Src: netip.MustParsePrefix("2001:db8::36/128")},
	}
}

func bindingRule() rib.Rule {
	return rib.Rule{
		Priority: 900, Table: 101,
		Src: netip.MustParsePrefix("198.51.100.4/32"), Dst: netip.MustParsePrefix("203.0.113.9/32"),
	}
}

// producedUplinks returns a manager over owner whose waits are short, and its
// netlink mock.
func producedUplinks(t *testing.T, owner RouteOwner) (*UplinkManager, *mockNetlinkOps) {
	t.Helper()
	mock := uplinkMock()
	producer := newRouteProducer(testLogger(), owner)
	producer.patience, producer.retry, producer.check = 200*time.Millisecond, 5*time.Millisecond, 20*time.Millisecond
	if fake, ok := owner.(interface {
		openKernel() (kernelReader, error)
	}); ok {
		producer.openKernel = fake.openKernel
	}
	uplinks := newUplinkManager(testLogger(), mock, producer)
	t.Cleanup(func() { _ = uplinks.Close(context.Background()) })
	return uplinks, mock
}

func TestUplink_RoutesAndRulesGoToTheProducer(t *testing.T) {
	owner := newFakeRouteOwner()
	uplinks, mock := producedUplinks(t, owner)
	write := errors.New("the uplinks wrote to the kernel")
	mock.routeReplaceFn = func(*vnl.Route) error { return write }
	mock.routeDelFn = func(*vnl.Route) error { return write }
	mock.ruleAddFn = func(*vnl.Rule) error { return write }
	mock.ruleDelFn = func(*vnl.Rule) error { return write }

	require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
	require.NoError(t, uplinks.BindTunnel(t.Context(), "isp-a", "hq", "198.51.100.4", "203.0.113.9"))
	routes, rules, calls := owner.state()
	assert.Equal(t, attRoutes(), routes)
	assert.Equal(t, append([]rib.Rule{bindingRule()}, attRules()...), rules)
	assert.Equal(t, []string{"Register", "AddRoutes", "AddRoutes"}, calls)

	require.NoError(t, uplinks.UnbindTunnel(t.Context(), "isp-a", "hq"))
	_, rules, _ = owner.state()
	assert.Equal(t, attRules(), rules)

	require.NoError(t, uplinks.RemoveUplink(t.Context(), "isp-a"))
	routes, rules, _ = owner.state()
	assert.Empty(t, routes)
	assert.Empty(t, rules)
}

func TestUplink_RouteOwnerErrorReachesTheCaller(t *testing.T) {
	refused := errors.New("the kernel refused the route")
	tests := []struct {
		call string
		run  func(*UplinkManager) error
	}{
		{"AddRoutes", func(u *UplinkManager) error {
			other := attUplink()
			other.Name, other.Interface, other.Table = "isp-b", "eth7", 102
			return u.EnsureUplink(t.Context(), other)
		}},
		{"AddRoutes", func(u *UplinkManager) error {
			return u.BindTunnel(t.Context(), "isp-a", "hq", "198.51.100.4", "203.0.113.9")
		}},
		{"WithdrawRoutes", func(u *UplinkManager) error { return u.UnbindTunnel(t.Context(), "isp-a", "bound") }},
		{"WithdrawRoutes", func(u *UplinkManager) error { return u.RemoveUplink(t.Context(), "isp-a") }},
		{"WithdrawRoutes", func(u *UplinkManager) error { return u.Close(t.Context()) }},
		{"EndOfSync", func(u *UplinkManager) error { return u.EndOfSync(t.Context()) }},
		{"SyncRoutes", func(u *UplinkManager) error { return u.EndOfSync(t.Context()) }},
	}
	for i, tt := range tests {
		t.Run(fmt.Sprintf("%d %s", i, tt.call), func(t *testing.T) {
			owner := newFakeRouteOwner()
			uplinks, _ := producedUplinks(t, owner)
			require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
			require.NoError(t, uplinks.BindTunnel(t.Context(), "isp-a", "bound", "198.51.100.4", "203.0.113.10"))
			owner.set(func() { owner.fail[tt.call] = refused })
			require.ErrorIs(t, tt.run(uplinks), refused)
		})
	}
}

// A part of an uplink that is not installed takes the rest with it, and the
// uplinks that were there before stay.
func TestUplink_RouteThatIsNotInstalledFailsTheUplink(t *testing.T) {
	owner := newFakeRouteOwner()
	uplinks, _ := producedUplinks(t, owner)
	other := attUplink()
	other.Name, other.Interface, other.Table, other.GatewayV6 = "isp-b", "eth7", 102, ""
	other.Addresses = []string{"192.0.2.4/29"}
	require.NoError(t, uplinks.EnsureUplink(t.Context(), other))
	before, beforeRules, _ := owner.state()

	owner.set(func() { owner.reason[netip.MustParsePrefix("::/0")] = "network is unreachable" })
	err := uplinks.EnsureUplink(t.Context(), attUplink())
	var missing *ErrRouteNotInstalled
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, "network is unreachable", missing.Reason)
	assert.Equal(t, attRoutes()[1], missing.Route)
	assert.False(t, uplinks.Has("isp-a"))

	routes, rules, _ := owner.state()
	assert.Equal(t, before, routes)
	assert.Equal(t, beforeRules, rules)
	assert.NoError(t, uplinks.RoutesErr())
}

// A route owner that comes back without the producer's routes gets the whole
// set and the end of the synchronization, although no uplink changes.
func TestUplink_WholeSetIsSentAgainAfterALostConnection(t *testing.T) {
	owner := newFakeRouteOwner()
	uplinks, _ := producedUplinks(t, owner)
	require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
	require.NoError(t, uplinks.BindTunnel(t.Context(), "isp-a", "hq", "198.51.100.4", "203.0.113.9"))
	require.NoError(t, uplinks.EndOfSync(t.Context()))

	owner.restart()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		routes, rules, calls := owner.state()
		assert.Equal(c, attRoutes(), routes)
		assert.Equal(c, append([]rib.Rule{bindingRule()}, attRules()...), rules)
		assert.Equal(c, []string{"Register", "SyncRoutes", "EndOfSync"}, calls)
	}, 5*time.Second, 5*time.Millisecond)
}

// The background resend that fails is visible until it succeeds.
func TestUplink_FailedResendIsReportedUntilItSucceeds(t *testing.T) {
	owner := newFakeRouteOwner()
	uplinks, _ := producedUplinks(t, owner)
	require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
	require.NoError(t, uplinks.EndOfSync(t.Context()))
	refused := errors.New("the kernel refused the table")
	owner.set(func() { owner.fail["SyncRoutes"] = refused })

	owner.restart()
	require.Eventually(t, func() bool { return errors.Is(uplinks.RoutesErr(), refused) }, 5*time.Second, 5*time.Millisecond)

	owner.set(func() { delete(owner.fail, "SyncRoutes") })
	require.Eventually(t, func() bool { return uplinks.RoutesErr() == nil }, 5*time.Second, 5*time.Millisecond)
	routes, _, _ := owner.state()
	assert.Equal(t, attRoutes(), routes)
}

// Until the end of the synchronization an owner that restarts gets the routes
// without the end mark: what an earlier process left is still in use.
func TestUplink_LeftRoutesStayUntilTheEndOfSync(t *testing.T) {
	owner := newFakeRouteOwner()
	old := rib.RouteKey{Table: 103, Prefix: netip.MustParsePrefix("0.0.0.0/0")}
	owner.left[old] = struct{}{}
	uplinks, _ := producedUplinks(t, owner)
	require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
	owner.restart()
	require.NoError(t, uplinks.BindTunnel(t.Context(), "isp-a", "hq", "198.51.100.4", "203.0.113.9"))
	routes, rules, calls := owner.state()
	assert.Equal(t, attRoutes(), routes)
	assert.Len(t, rules, 3)
	assert.NotContains(t, calls, "EndOfSync")
	assert.NotContains(t, calls, "SyncRoutes")
	assert.Contains(t, owner.left, old)

	require.NoError(t, uplinks.EndOfSync(t.Context()))
	assert.Empty(t, owner.left)
}

func TestUplink_CallWaitsForAnAbsentRouteOwner(t *testing.T) {
	t.Run("it returns in time", func(t *testing.T) {
		owner := newFakeRouteOwner()
		uplinks, _ := producedUplinks(t, owner)
		uplinks.producer.patience = 5 * time.Second
		owner.goAway()
		back := time.AfterFunc(30*time.Millisecond, owner.comeBack)
		defer back.Stop()
		require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
		routes, _, _ := owner.state()
		assert.Equal(t, attRoutes(), routes)
	})
	t.Run("it stays away", func(t *testing.T) {
		owner := newFakeRouteOwner()
		uplinks, _ := producedUplinks(t, owner)
		owner.goAway()
		require.ErrorIs(t, uplinks.EnsureUplink(t.Context(), attUplink()), ErrRouteOwnerUnavailable)
		assert.False(t, uplinks.Has("isp-a"))
		require.ErrorIs(t, uplinks.RoutesErr(), ErrRouteOwnerUnavailable)

		// The refused uplink is not sent when the owner is back.
		owner.comeBack()
		require.Eventually(t, func() bool { return uplinks.RoutesErr() == nil }, 5*time.Second, 5*time.Millisecond)
		routes, rules, _ := owner.state()
		assert.Empty(t, routes)
		assert.Empty(t, rules)
	})
}

// Two tunnels with the same outer endpoints share one rule.
func TestUplink_SharedRuleStaysUntilItsLastTunnelIsUnbound(t *testing.T) {
	owner := newFakeRouteOwner()
	uplinks, _ := producedUplinks(t, owner)
	require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
	for _, name := range []string{"gre", "vxlan"} {
		require.NoError(t, uplinks.BindTunnel(t.Context(), "isp-a", name, "198.51.100.4", "203.0.113.9"))
	}
	require.NoError(t, uplinks.UnbindTunnel(t.Context(), "isp-a", "gre"))
	_, rules, _ := owner.state()
	assert.Contains(t, rules, bindingRule())
	require.NoError(t, uplinks.UnbindTunnel(t.Context(), "isp-a", "vxlan"))
	_, rules, _ = owner.state()
	assert.NotContains(t, rules, bindingRule())
}

// A removal that failed is still owed: the next successful call carries it.
func TestUplink_FailedRemovalIsTriedAgain(t *testing.T) {
	owner := newFakeRouteOwner()
	uplinks, _ := producedUplinks(t, owner)
	require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
	require.NoError(t, uplinks.EndOfSync(t.Context()))
	refused := errors.New("the kernel refused the removal")
	owner.set(func() { owner.fail["WithdrawRoutes"], owner.fail["SyncRoutes"] = refused, refused })
	require.ErrorIs(t, uplinks.RemoveUplink(t.Context(), "isp-a"), refused)

	owner.set(func() { clear(owner.fail) })
	require.Eventually(t, func() bool { return uplinks.RoutesErr() == nil }, 5*time.Second, 5*time.Millisecond)
	routes, rules, _ := owner.state()
	assert.Empty(t, routes)
	assert.Empty(t, rules)
}

func TestUplink_CloseWithdrawsEverythingAndEndsTheProducer(t *testing.T) {
	owner := newFakeRouteOwner()
	uplinks, _ := producedUplinks(t, owner)
	require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
	require.NoError(t, uplinks.EndOfSync(t.Context()))
	require.NoError(t, uplinks.Close(t.Context()))
	routes, rules, _ := owner.state()
	assert.Empty(t, routes)
	assert.Empty(t, rules)
	assert.Nil(t, uplinks.producer.stop)

	require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
	routes, _, _ = owner.state()
	assert.Equal(t, attRoutes(), routes)
}

// stoppableOwner is a route owner that can be told of a planned stop.
type stoppableOwner struct {
	*fakeRouteOwner
	err   error
	stops int
}

func (s *stoppableOwner) Stopped(context.Context) error {
	s.stops++
	return s.err
}

// A withdrawal that Close could not finish is outstanding until the route
// owner confirms it.
func TestUplink_FailedCloseIsTriedAgain(t *testing.T) {
	refused := errors.New("the kernel refused the removal")
	for _, ended := range []bool{false, true} {
		t.Run(fmt.Sprintf("after the end of sync %t", ended), func(t *testing.T) {
			owner := newFakeRouteOwner()
			uplinks, _ := producedUplinks(t, owner)
			require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
			if ended {
				require.NoError(t, uplinks.EndOfSync(t.Context()))
			}
			owner.set(func() { owner.fail["WithdrawRoutes"], owner.fail["SyncRoutes"] = refused, refused })
			require.ErrorIs(t, uplinks.Close(t.Context()), refused)
			require.ErrorIs(t, uplinks.RoutesErr(), refused)
			require.ErrorIs(t, uplinks.Close(t.Context()), refused, "the routes are still there")

			owner.set(func() { clear(owner.fail) })
			require.NoError(t, uplinks.Close(t.Context()))
			require.NoError(t, uplinks.RoutesErr())
			routes, rules, _ := owner.state()
			assert.Empty(t, routes)
			assert.Empty(t, rules)
		})
	}
	t.Run("a planned stop", func(t *testing.T) {
		owner := &stoppableOwner{fakeRouteOwner: newFakeRouteOwner(), err: refused}
		uplinks, _ := producedUplinks(t, owner)
		require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
		require.NoError(t, uplinks.EndOfSync(t.Context()))
		require.ErrorIs(t, uplinks.Close(t.Context()), refused)
		owner.err = nil
		require.NoError(t, uplinks.Close(t.Context()))
		assert.Equal(t, 2, owner.stops)
	})
}

// An end of the synchronization that fails ends the goroutine an earlier
// failure of the same start began.
func TestUplink_FailedEndOfSyncLeavesNoFollower(t *testing.T) {
	owner := newFakeRouteOwner()
	uplinks, _ := producedUplinks(t, owner)
	owner.goAway()
	require.ErrorIs(t, uplinks.EnsureUplink(t.Context(), attUplink()), ErrRouteOwnerUnavailable)
	require.NotNil(t, uplinks.producer.stop, "the producer follows the owner until it is back")
	require.ErrorIs(t, uplinks.EndOfSync(t.Context()), ErrRouteOwnerUnavailable)
	assert.Nil(t, uplinks.producer.stop)
}
