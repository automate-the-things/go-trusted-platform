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

package servicevip

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ct"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

var errSwitch = errors.New("switch refused")

// fakeBridge is a bridge as OVS behaves: adding a flow replaces the one with
// its table, priority and match, cookie included; a flow to a group that
// does not exist is refused; deleting a group deletes the flows to it.
type fakeBridge struct {
	policy.FlowController // the methods the programmer does not use

	flows  map[string]zoneflows.FlowRule
	groups map[uint32]*openflow.GroupMod

	// failFlow refuses the flows it returns true for; those before it in
	// the batch are installed.
	failFlow func(zoneflows.FlowRule) bool

	addGroupErr, deleteFlowErr, deleteGroupErr, flushErr, listErr, descErr error

	// onInstall sees each batch of flows before any of it is installed.
	onInstall func([]zoneflows.FlowRule)

	// onFlush sees the zones that are flushed.
	onFlush func(zone uint16)

	writes int
}

func newFakeBridge() *fakeBridge {
	return &fakeBridge{flows: map[string]zoneflows.FlowRule{}, groups: map[uint32]*openflow.GroupMod{}}
}

func flowName(r zoneflows.FlowRule) string {
	return fmt.Sprintf("%d/%d/%s", r.Table, r.Priority, r.Match)
}

func (f *fakeBridge) InstallFlows(_ string, rules []zoneflows.FlowRule) error {
	f.writes++
	if f.onInstall != nil {
		f.onInstall(rules)
	}
	for _, r := range rules {
		if err := ovs.ValidateFlowMod(&ovs.FlowMod{
			Table: r.Table, Priority: r.Priority, Match: r.Match, Actions: r.Actions, Cookie: r.Cookie,
		}); err != nil {
			return err
		}
	}
	for _, r := range rules {
		if f.failFlow != nil && f.failFlow(r) {
			return errSwitch
		}
		if id, ok := strings.CutPrefix(r.Actions, "group:"); ok {
			n, err := strconv.ParseUint(id, 10, 32)
			if err != nil {
				return err
			}
			if _, exists := f.groups[uint32(n)]; !exists {
				return fmt.Errorf("flow to missing group %d", n)
			}
		}
		f.flows[flowName(r)] = r
	}
	return nil
}

func (f *fakeBridge) DeleteFlow(_ string, match string) error {
	f.writes++
	if f.deleteFlowErr != nil {
		return f.deleteFlowErr
	}
	value, mask, masked := strings.Cut(strings.TrimPrefix(match, "cookie="), "/")
	want, err := strconv.ParseUint(value, 0, 64)
	if err != nil {
		return err
	}
	bits := ^uint64(0)
	if masked {
		if bits, err = strconv.ParseUint(mask, 0, 64); err != nil {
			return err
		}
	}
	for name, r := range f.flows {
		var cookie uint64
		if r.Cookie != "" {
			if cookie, err = strconv.ParseUint(r.Cookie, 0, 64); err != nil {
				return err
			}
		}
		if cookie&bits == want&bits {
			delete(f.flows, name)
		}
	}
	return nil
}

func (f *fakeBridge) ListFlows(string) ([]string, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := make([]string, 0, len(f.flows))
	for _, r := range f.flows {
		cookie := r.Cookie
		if cookie == "" {
			cookie = "0x0"
		}
		out = append(out, fmt.Sprintf("table=%d,priority=%d,cookie=%s", r.Table, r.Priority, cookie))
	}
	return out, nil
}

func (f *fakeBridge) AddGroup(ctx context.Context, _ string, g *openflow.GroupMod) error {
	f.writes++
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.addGroupErr != nil {
		return f.addGroupErr
	}
	if _, exists := f.groups[g.GroupID]; exists {
		return fmt.Errorf("group %d exists", g.GroupID)
	}
	f.groups[g.GroupID] = g
	return nil
}

func (f *fakeBridge) ModifyGroup(_ context.Context, _ string, g *openflow.GroupMod) error {
	f.writes++
	f.groups[g.GroupID] = g
	return nil
}

func (f *fakeBridge) DeleteGroup(ctx context.Context, _ string, id uint32) error {
	f.writes++
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.deleteGroupErr != nil {
		return f.deleteGroupErr
	}
	delete(f.groups, id)
	for name, r := range f.flows {
		if r.Actions == fmt.Sprintf("group:%d", id) {
			delete(f.flows, name)
		}
	}
	return nil
}

func (f *fakeBridge) FlushConntrackZone(_ context.Context, _ string, zone uint16) error {
	f.writes++
	if f.flushErr != nil {
		return f.flushErr
	}
	if f.onFlush != nil {
		f.onFlush(zone)
	}
	return nil
}

func (f *fakeBridge) GetGroupDesc(context.Context, string) ([]openflow.GroupDesc, error) {
	if f.descErr != nil {
		return nil, f.descErr
	}
	out := make([]openflow.GroupDesc, 0, len(f.groups))
	for id, g := range f.groups {
		out = append(out, openflow.GroupDesc{Type: g.Type, GroupID: id, Buckets: g.Buckets})
	}
	return out, nil
}

// forward returns what the bridge does with a new connection to a service
// port: the endpoints of the group, or nil when it is dropped or unmatched.
func (f *fakeBridge) forward(t *testing.T, addr string, port uint16) []string {
	t.Helper()
	for _, r := range f.flows {
		if !strings.Contains(r.Match, "ct_state=+new+trk") ||
			!strings.HasSuffix(r.Match, fmt.Sprintf("nw_dst=%s,tp_dst=%d", addr, port)) {
			continue
		}
		id, err := strconv.ParseUint(strings.TrimPrefix(r.Actions, "group:"), 10, 32)
		require.NoError(t, err)
		group, ok := f.groups[uint32(id)]
		require.True(t, ok, "flow to missing group %d", id)
		var out []string
		for _, bucket := range group.Buckets {
			action, ok := bucket.Actions[0].(*openflow.ActionCT)
			require.True(t, ok)
			out = append(out, bucketNAT(t, bucket, action.Zone, testConfig().Tables.Hairpin).AddrMin.String())
		}
		return out
	}
	return nil
}

// actions returns the bridge's flows without their cookies.
func (f *fakeBridge) actions() map[string]string {
	out := make(map[string]string, len(f.flows))
	for name, r := range f.flows {
		out[name] = r.Actions
	}
	return out
}

// requireSame fails unless every flow of the desired services is on the
// bridge, and no other one is.
func (f *fakeBridge) requireSame(t *testing.T, allocator *ct.ZoneAllocator, desired ...Bound) {
	t.Helper()
	fresh := newFakeBridge()
	p, err := NewProgrammer(Deps{Controller: fresh, Groups: fresh, Conntrack: fresh, Allocator: allocator, Config: testConfig()})
	require.NoError(t, err)
	require.NoError(t, p.Sync(context.Background(), desired))
	names := func(b *fakeBridge) []string {
		out := make([]string, 0, len(b.flows))
		for name := range b.flows {
			out = append(out, name)
		}
		return out
	}
	assert.ElementsMatch(t, names(fresh), names(f))
	assert.Len(t, f.groups, len(fresh.groups))
}

func newTestProgrammer(t *testing.T, bridge *fakeBridge, allocator *ct.ZoneAllocator) *Programmer {
	t.Helper()
	p, err := NewProgrammer(Deps{Controller: bridge, Groups: bridge, Conntrack: bridge, Allocator: allocator, Config: testConfig()})
	require.NoError(t, err)
	return p
}

func bound(name, address string, endpoints ...string) Bound {
	svc := testService()
	svc.Key.Name = name
	svc.Address = netip.MustParseAddr(address)
	svc.Endpoints = nil
	for i, endpoint := range endpoints {
		svc.Endpoints = append(svc.Endpoints, Endpoint{
			Instance: fmt.Sprintf("%s-%d", name, i), Address: netip.MustParseAddr(endpoint),
		})
	}
	return Bound{VRF: testVRF.Number, Service: svc}
}

func TestNewProgrammer_RefusesMissingDependency(t *testing.T) {
	bridge := newFakeBridge()
	full := Deps{Controller: bridge, Groups: bridge, Conntrack: bridge, Allocator: ct.NewZoneAllocator(nil), Config: testConfig()}
	for name, strip := range map[string]func(*Deps){
		"controller": func(d *Deps) { d.Controller = nil },
		"groups":     func(d *Deps) { d.Groups = nil },
		"conntrack":  func(d *Deps) { d.Conntrack = nil },
		"allocator":  func(d *Deps) { d.Allocator = nil },
		"bridge":     func(d *Deps) { d.Config.Bridge = "" },
	} {
		t.Run(name, func(t *testing.T) {
			deps := full
			strip(&deps)
			_, err := NewProgrammer(deps)
			require.ErrorIs(t, err, errMissingDependency)
		})
	}
}

// TestProgrammer_SyncConverges follows one programmer through a series of
// desired sets: after each the bridge holds that set and nothing else.
func TestProgrammer_SyncConverges(t *testing.T) {
	const vipA, vipB, ep1, ep2 = "198.51.100.10", "198.51.100.11", "192.0.2.11", "192.0.2.12"
	headless := bound("web", vipA, ep1)
	headless.Service.Kind = KindHeadless
	onePort := bound("web", vipA, ep1)
	onePort.Service.Ports = onePort.Service.Ports[:1]
	otherVRF := bound("other", vipA, ep2)
	otherVRF.VRF = testVRF.Number + 1

	steps := []struct {
		name    string
		desired []Bound
		wantA   []string
		wantB   []string
		zones   int
	}{
		{"one service", []Bound{bound("web", vipA, ep1, ep2)}, []string{ep1, ep2}, nil, 2},
		{"endpoint removed", []Bound{bound("web", vipA, ep2)}, []string{ep2}, nil, 2},
		{"no endpoint drops", []Bound{bound("web", vipA)}, nil, nil, 2},
		{"endpoint back", []Bound{bound("web", vipA, ep1)}, []string{ep1}, nil, 2},
		{"port removed", []Bound{onePort}, []string{ep1}, nil, 2},
		{"second service shares the endpoint", []Bound{bound("web", vipA, ep1), bound("api", vipB, ep1)}, []string{ep1}, []string{ep1}, 2},
		{"the sharing service leaves", []Bound{bound("web", vipA, ep1)}, []string{ep1}, nil, 2},
		{"it comes back and the first leaves", []Bound{bound("api", vipB, ep1)}, nil, []string{ep1}, 2},
		{"the first is back and takes over the shared flows", []Bound{bound("web", vipA, ep1), bound("api", vipB, ep1)}, []string{ep1}, []string{ep1}, 2},
		{"it leaves the shared flows to the other", []Bound{bound("api", vipB, ep1)}, nil, []string{ep1}, 2},
		{"an address moves to another service", []Bound{bound("web", vipB, ep2)}, nil, []string{ep2}, 2},
		{"headless has nothing", []Bound{headless}, nil, nil, 0},
		{"a second VRF has its own zones", []Bound{bound("web", vipB, ep1), otherVRF}, []string{ep2}, []string{ep1}, 4},
		{"empty", nil, nil, nil, 0},
	}

	bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
	p := newTestProgrammer(t, bridge, allocator)
	for _, step := range steps {
		require.NoError(t, p.Sync(context.Background(), step.desired), step.name)
		assert.ElementsMatch(t, step.wantA, bridge.forward(t, vipA, 80), step.name)
		assert.ElementsMatch(t, step.wantB, bridge.forward(t, vipB, 80), step.name)
		assert.Len(t, allocator.Snapshot(), step.zones, step.name)
		bridge.requireSame(t, allocator, step.desired...)

		writes := bridge.writes
		require.NoError(t, p.Sync(context.Background(), step.desired), step.name)
		assert.Equal(t, writes, bridge.writes, "%s: an unchanged set writes nothing", step.name)
	}
	assert.Empty(t, bridge.flows)
	assert.Empty(t, bridge.groups)
}

// TestProgrammer_LeavesOthersAlone keeps flows, groups and zones of other
// owners through a Sync, a removal and a Stop.
func TestProgrammer_LeavesOthersAlone(t *testing.T) {
	ctx := context.Background()
	bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
	require.NoError(t, bridge.InstallFlows("", []zoneflows.FlowRule{
		{Table: 0, Priority: 1, Actions: "normal"},
		{Table: 0, Priority: 2, Match: "in_port=1", Actions: "drop", Cookie: "0xf1be000600000001"},
	}))
	require.NoError(t, bridge.AddGroup(ctx, "", openflow.NewGroupMod(openflow.OFPGCAdd, openflow.OFPGTSelect, 0x4c420001)))
	_, err := allocator.Allocate(ctx, "lb", "x")
	require.NoError(t, err)

	p := newTestProgrammer(t, bridge, allocator)
	require.NoError(t, p.Sync(ctx, []Bound{bound("web", "198.51.100.10", "192.0.2.11")}))
	require.NoError(t, p.Sync(ctx, nil))
	require.NoError(t, p.Sync(ctx, []Bound{bound("web", "198.51.100.10", "192.0.2.11")}))
	require.NoError(t, p.Stop(ctx))

	assert.Len(t, bridge.flows, 2)
	assert.Len(t, bridge.groups, 1)
	assert.Len(t, allocator.Snapshot(), 1)
}

// TestProgrammer_RestartSweepsPreviousProcess starts a second programmer on
// the bridge the first left, with one service gone and one kept.
func TestProgrammer_RestartSweepsPreviousProcess(t *testing.T) {
	ctx := context.Background()
	bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
	gone := bound("gone", "198.51.100.11", "192.0.2.12")
	gone.VRF = testVRF.Number + 1
	kept := bound("web", "198.51.100.10", "192.0.2.11")
	require.NoError(t, newTestProgrammer(t, bridge, allocator).Sync(ctx, []Bound{kept, gone}))

	require.NoError(t, newTestProgrammer(t, bridge, allocator).Sync(ctx, []Bound{kept}))

	assert.Equal(t, []string{"192.0.2.11"}, bridge.forward(t, "198.51.100.10", 80))
	assert.Nil(t, bridge.forward(t, "198.51.100.11", 80))
	assert.Len(t, allocator.Snapshot(), 2)
	bridge.requireSame(t, allocator, kept)
}

// TestProgrammer_RestartKeepsPreviousUntilReplaced restarts on a bridge that
// refuses the new install: the service of the previous process goes on, as do
// its groups and zone, however often the install fails. The first Sync that
// succeeds removes what the previous process left.
func TestProgrammer_RestartKeepsPreviousUntilReplaced(t *testing.T) {
	const vip, old, fresh = "198.51.100.10", "192.0.2.11", "192.0.2.12"
	ctx := context.Background()
	for name, tt := range map[string]struct {
		arm    func(*fakeBridge)
		wantAt map[uint16][]string
	}{
		"group refused": {
			func(b *fakeBridge) { b.addGroupErr = errSwitch },
			map[uint16][]string{80: {old}, 53: {old}},
		},
		"flow refused after another was replaced": {
			func(b *fakeBridge) {
				b.failFlow = func(r zoneflows.FlowRule) bool {
					return strings.HasPrefix(r.Actions, "group:") && strings.HasSuffix(r.Match, "tp_dst=53")
				}
			},
			map[uint16][]string{80: {fresh}, 53: {old}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
			gone := bound("gone", "198.51.100.11", old)
			gone.VRF = testVRF.Number + 1
			require.NoError(t, newTestProgrammer(t, bridge, allocator).Sync(ctx, []Bound{bound("web", vip, old), gone}))

			p := newTestProgrammer(t, bridge, allocator)
			desired := []Bound{bound("web", vip, fresh)}
			tt.arm(bridge)
			bridge.onFlush = func(zone uint16) { t.Errorf("zone %d of a service in use was flushed", zone) }
			var groups []int
			for range 4 {
				require.ErrorIs(t, p.Sync(ctx, desired), errSwitch)
				for port, want := range tt.wantAt {
					assert.Equal(t, want, bridge.forward(t, vip, port), "port %d", port)
				}
				groups = append(groups, len(bridge.groups))
			}
			assert.Equal(t, groups[1], groups[3], "a repeated failure uses up group IDs")
			assert.Len(t, allocator.Snapshot(), 4)

			bridge.addGroupErr, bridge.failFlow, bridge.onFlush = nil, nil, nil
			require.NoError(t, p.Sync(ctx, desired))
			assert.Equal(t, []string{fresh}, bridge.forward(t, vip, 80))
			assert.Equal(t, []string{fresh}, bridge.forward(t, vip, 53))
			assert.Len(t, allocator.Snapshot(), 2)
			bridge.requireSame(t, allocator, desired...)
		})
	}
}

// TestProgrammer_RestartDoesNotWaitForInvalidService restarts with a service
// Rules refuses: what the previous process left is removed all the same.
func TestProgrammer_RestartDoesNotWaitForInvalidService(t *testing.T) {
	ctx := context.Background()
	bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
	kept := bound("web", "198.51.100.10", "192.0.2.11")
	gone := bound("gone", "198.51.100.11", "192.0.2.12")
	require.NoError(t, newTestProgrammer(t, bridge, allocator).Sync(ctx, []Bound{kept, gone}))

	invalid := bound("bad", "198.51.100.12", "192.0.2.12")
	invalid.Service.Ports = []Port{{Name: "s", Protocol: "sctp", Port: 1, TargetPort: 1}}
	require.ErrorIs(t, newTestProgrammer(t, bridge, allocator).Sync(ctx, []Bound{kept, invalid}), ErrProtocol)
	bridge.requireSame(t, allocator, kept)
}

// TestProgrammer_CutoverWaitsForReplyFlows moves a service to another
// endpoint: the switch has confirmed every flow of the endpoint when the
// batch that sends connections to it goes out.
func TestProgrammer_CutoverWaitsForReplyFlows(t *testing.T) {
	ctx := context.Background()
	bridge := newFakeBridge()
	p := newTestProgrammer(t, bridge, ct.NewZoneAllocator(nil))
	require.NoError(t, p.Sync(ctx, []Bound{bound("web", "198.51.100.10", "192.0.2.11")}))

	endpointFlows := func() int {
		n := 0
		for _, r := range bridge.flows {
			if strings.Contains(r.Match, "nw_src=192.0.2.12") {
				n++
			}
		}
		return n
	}
	var confirmed []int
	bridge.onInstall = func(rules []zoneflows.FlowRule) {
		for _, r := range rules {
			if strings.HasPrefix(r.Actions, "group:") {
				confirmed = append(confirmed, endpointFlows())
				return
			}
		}
	}
	require.NoError(t, p.Sync(ctx, []Bound{bound("web", "198.51.100.10", "192.0.2.12")}))
	require.Positive(t, endpointFlows())
	assert.Equal(t, []int{endpointFlows()}, confirmed)
}

// TestProgrammer_ReinstallsWhatTheBridgeLost covers a bridge that lost the
// flows or the groups behind the programmer's back.
func TestProgrammer_ReinstallsWhatTheBridgeLost(t *testing.T) {
	ctx := context.Background()
	desired := []Bound{bound("web", "198.51.100.10", "192.0.2.11"), bound("api", "198.51.100.11", "192.0.2.11")}
	for name, lose := range map[string]func(*fakeBridge){
		"flows":  func(b *fakeBridge) { clear(b.flows) },
		"groups": func(b *fakeBridge) { clear(b.groups) },
		"both":   func(b *fakeBridge) { clear(b.flows); clear(b.groups) },
	} {
		t.Run(name, func(t *testing.T) {
			bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
			p := newTestProgrammer(t, bridge, allocator)
			require.NoError(t, p.Sync(ctx, desired))
			lose(bridge)
			require.NoError(t, p.Sync(ctx, desired))
			assert.Equal(t, []string{"192.0.2.11"}, bridge.forward(t, "198.51.100.10", 80))
			bridge.requireSame(t, allocator, desired...)
		})
	}
}

// TestProgrammer_FailedInstallRollsBack fails the install of one service:
// nothing of it stays, the other service is programmed, the error comes
// back, and the next Sync repairs it.
func TestProgrammer_FailedInstallRollsBack(t *testing.T) {
	ctx := context.Background()
	bad := bound("bad", "198.51.100.11", "192.0.2.12")
	bad.VRF = testVRF.Number + 1
	large := bad
	large.Service.Endpoints = nil
	for i := range 1024 {
		large.Service.Endpoints = append(large.Service.Endpoints, Endpoint{
			Instance: fmt.Sprintf("large-%d", i), Address: netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}),
		})
	}
	sctp := bad
	sctp.Service.Ports = []Port{{Name: "s", Protocol: "sctp", Port: 1, TargetPort: 1}}
	good := bound("web", "198.51.100.10", "192.0.2.11")
	isBad := func(r zoneflows.FlowRule) bool {
		return strings.HasPrefix(r.Actions, "group:") && strings.Contains(r.Match, "198.51.100.11")
	}

	tests := []struct {
		name    string
		bad     Bound
		arm     func(*fakeBridge)
		wantErr error
	}{
		{"flow refused half way", bad, func(b *fakeBridge) { b.failFlow = isBad }, errSwitch},
		{"more endpoints than a group holds", large, func(*fakeBridge) {}, ErrTooManyEndpoints},
		{"unsupported protocol", sctp, func(*fakeBridge) {}, ErrProtocol},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
			tt.arm(bridge)
			p := newTestProgrammer(t, bridge, allocator)

			err := p.Sync(ctx, []Bound{tt.bad, good})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "acme/shop/bad")
			require.ErrorIs(t, err, tt.wantErr)
			assert.Len(t, allocator.Snapshot(), 2, "the failed service's zones are released")
			bridge.failFlow = nil
			bridge.requireSame(t, allocator, good)

			require.NoError(t, p.Sync(ctx, []Bound{bad, good}))
			assert.Equal(t, []string{"192.0.2.12"}, bridge.forward(t, "198.51.100.11", 80))
		})
	}

	t.Run("group refused", func(t *testing.T) {
		bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
		bridge.addGroupErr = errSwitch
		p := newTestProgrammer(t, bridge, allocator)
		require.ErrorIs(t, p.Sync(ctx, []Bound{good}), errSwitch)
		assert.Empty(t, bridge.flows)
		assert.Empty(t, bridge.groups)
		assert.Empty(t, allocator.Snapshot())
	})
}

// TestProgrammer_InstallsIPv6Service puts an IPv6 service on a bridge that
// accepts what the switch client can encode.
func TestProgrammer_InstallsIPv6Service(t *testing.T) {
	ctx := context.Background()
	bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
	p := newTestProgrammer(t, bridge, allocator)
	require.NoError(t, p.Sync(ctx, []Bound{bound("web", "2001:db8::10", "2001:db8:1::1")}))
	assert.NotEmpty(t, bridge.flows)
	assert.Len(t, bridge.groups, 2)
	require.NoError(t, p.Stop(ctx))
	assert.Empty(t, bridge.flows)
	assert.Empty(t, bridge.groups)
}

// TestProgrammer_FamiliesKeepTheirHairpinLookup removes the last service of
// one IP family from a VRF: the hairpin lookup of that family goes and the
// one the services of the other family share stays.
func TestProgrammer_FamiliesKeepTheirHairpinLookup(t *testing.T) {
	const reply4, reply6 = "reg5=7,ct_zone=%d,dl_type=0x0800", "reg5=7,ct_zone=%d,dl_type=0x86dd"
	web4 := bound("web4", "198.51.100.10", "192.0.2.11")
	api4 := bound("api4", "198.51.100.11", "192.0.2.12")
	web6 := bound("web6", "2001:db8::10", "2001:db8:1::11")
	api6 := bound("api6", "2001:db8::11", "2001:db8:1::12")
	for name, tc := range map[string]struct {
		first, last []Bound
		kept, gone  string
	}{
		"IPv4 removed": {first: []Bound{web4, web6, api6}, last: []Bound{api6}, kept: reply6, gone: reply4},
		"IPv6 removed": {first: []Bound{web6, web4, api4}, last: []Bound{api4}, kept: reply4, gone: reply6},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
			p := newTestProgrammer(t, bridge, allocator)
			lookups := func(match string) int {
				found := 0
				for zone := range 1 << 16 {
					if _, ok := bridge.flows[flowName(zoneflows.FlowRule{
						Table: 42, Priority: prioHairpin, Match: fmt.Sprintf(match, zone),
					})]; ok {
						found++
					}
				}
				return found
			}

			require.NoError(t, p.Sync(ctx, tc.first))
			assert.Equal(t, 1, lookups(tc.kept))
			assert.Equal(t, 1, lookups(tc.gone))

			require.NoError(t, p.Sync(ctx, tc.last))
			assert.Equal(t, 1, lookups(tc.kept))
			assert.Zero(t, lookups(tc.gone))
			bridge.requireSame(t, allocator, tc.last...)
		})
	}
}

// TestProgrammer_FailedUpdateKeepsPrevious fails the update of a programmed
// service half way: it goes on as it was, on its old group.
func TestProgrammer_FailedUpdateKeepsPrevious(t *testing.T) {
	ctx := context.Background()
	bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
	p := newTestProgrammer(t, bridge, allocator)
	before := bound("web", "198.51.100.10", "192.0.2.11")
	after := bound("web", "198.51.100.10", "192.0.2.12")
	require.NoError(t, p.Sync(ctx, []Bound{before}))
	want := bridge.actions()

	// A flow of the new endpoint fails, after others replaced theirs.
	bridge.failFlow = func(r zoneflows.FlowRule) bool {
		return r.Table == int(testConfig().Tables.Hairpin) && strings.Contains(r.Match, "192.0.2.12,tcp") ||
			strings.Contains(r.Match, "nw_src=192.0.2.12") && strings.Contains(r.Match, "tp_src=5353")
	}
	require.ErrorIs(t, p.Sync(ctx, []Bound{after}), errSwitch)
	assert.Equal(t, want, bridge.actions())
	assert.Equal(t, []string{"192.0.2.11"}, bridge.forward(t, "198.51.100.10", 80))

	bridge.failFlow = nil
	require.NoError(t, p.Sync(ctx, []Bound{after}))
	assert.Equal(t, []string{"192.0.2.12"}, bridge.forward(t, "198.51.100.10", 80))
	bridge.requireSame(t, allocator, after)
}

// TestProgrammer_FailedCleanupIsRetried fails each step that takes a removed
// service off the bridge: the error comes back and the next Sync finishes.
func TestProgrammer_FailedCleanupIsRetried(t *testing.T) {
	ctx := context.Background()
	for name, field := range map[string]func(*fakeBridge) *error{
		"list flows":   func(b *fakeBridge) *error { return &b.listErr },
		"list groups":  func(b *fakeBridge) *error { return &b.descErr },
		"delete flow":  func(b *fakeBridge) *error { return &b.deleteFlowErr },
		"delete group": func(b *fakeBridge) *error { return &b.deleteGroupErr },
		"flush zone":   func(b *fakeBridge) *error { return &b.flushErr },
	} {
		t.Run(name, func(t *testing.T) {
			bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
			p := newTestProgrammer(t, bridge, allocator)
			require.NoError(t, p.Sync(ctx, []Bound{bound("web", "198.51.100.10", "192.0.2.11")}))
			*field(bridge) = errSwitch
			require.ErrorIs(t, p.Sync(ctx, nil), errSwitch)
			*field(bridge) = nil
			require.NoError(t, p.Sync(ctx, nil))
			assert.Empty(t, bridge.flows)
			assert.Empty(t, bridge.groups)
			assert.Empty(t, allocator.Snapshot())
		})
	}
}

// TestProgrammer_FlushesZoneBeforeRelease keeps the conntrack entries of one
// VRF out of the next that gets one of its zones: each zone is flushed once
// nothing adds to it, while it is still reserved, and stays reserved when that
// fails.
func TestProgrammer_FlushesZoneBeforeRelease(t *testing.T) {
	ctx := context.Background()
	bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
	p := newTestProgrammer(t, bridge, allocator)
	kept := bound("web", "198.51.100.10", "192.0.2.11")
	leaving := bound("api", "198.51.100.11", "192.0.2.12")
	leaving.VRF = testVRF.Number + 1
	require.NoError(t, p.Sync(ctx, []Bound{kept}))
	before := allocator.Snapshot()
	require.NoError(t, p.Sync(ctx, []Bound{kept, leaving}))
	zones := make(map[uint16]string)
	for _, key := range vrfZoneKeys(leaving.VRF) {
		zone, ok := allocator.Lookup(AllocatorOwner, key)
		require.True(t, ok)
		zones[zone] = key
	}
	require.Len(t, zones, 2)

	bridge.flushErr = errSwitch
	require.ErrorIs(t, p.Sync(ctx, []Bound{kept}), errSwitch)
	for zone, key := range zones {
		held, ok := allocator.Lookup(AllocatorOwner, key)
		require.True(t, ok, "a zone that was not flushed was released")
		assert.Equal(t, zone, held)
	}

	var flushed []uint16
	bridge.flushErr = nil
	bridge.onFlush = func(id uint16) {
		flushed = append(flushed, id)
		_, reserved := allocator.Lookup(AllocatorOwner, zones[id])
		assert.True(t, reserved, "the zone was released before the flush")
		assert.Nil(t, bridge.forward(t, "198.51.100.11", 80), "the service still adds entries")
	}
	require.NoError(t, p.Sync(ctx, []Bound{kept}))
	want := make([]uint16, 0, len(zones))
	for zone := range zones {
		want = append(want, zone)
	}
	assert.ElementsMatch(t, want, flushed)
	assert.Equal(t, before, allocator.Snapshot())
}

// TestProgrammer_RefusesConflicts refuses what would silently replace
// another service's flows.
func TestProgrammer_RefusesConflicts(t *testing.T) {
	twice := bound("web", "198.51.100.10", "192.0.2.11")
	twice.Service.Ports = append(twice.Service.Ports, Port{Name: "again", Protocol: ProtocolTCP, Port: 80, TargetPort: 9})
	first := bound("api", "198.51.100.10", "192.0.2.12")
	for name, tt := range map[string]struct {
		desired []Bound
		want    []string
	}{
		"address and port": {[]Bound{bound("web", "198.51.100.10", "192.0.2.11"), first}, []string{"192.0.2.12"}},
		"key":              {[]Bound{first, bound("api", "198.51.100.12", "192.0.2.11")}, []string{"192.0.2.12"}},
		"port twice":       {[]Bound{twice}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			bridge := newFakeBridge()
			p := newTestProgrammer(t, bridge, ct.NewZoneAllocator(nil))
			require.ErrorIs(t, p.Sync(context.Background(), tt.desired), errConflict)
			assert.Equal(t, tt.want, bridge.forward(t, "198.51.100.10", 80))
			assert.Nil(t, bridge.forward(t, "198.51.100.12", 80))
		})
	}
}

// TestProgrammer_CanceledSyncStillRollsBack cancels the context during an
// install: what was installed is taken back all the same.
func TestProgrammer_CanceledSyncStillRollsBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
	p := newTestProgrammer(t, bridge, allocator)
	kept := bound("web", "198.51.100.10", "192.0.2.11")
	require.NoError(t, p.Sync(ctx, []Bound{kept}))
	added := bound("api", "198.51.100.11", "192.0.2.12")
	bridge.failFlow = func(zoneflows.FlowRule) bool {
		cancel()
		return true
	}
	require.ErrorIs(t, p.Sync(ctx, []Bound{kept, added}), errSwitch)
	require.ErrorIs(t, p.Sync(ctx, []Bound{kept, added}), context.Canceled)
	bridge.requireSame(t, allocator, kept)
}

// TestProgrammer_StopThenSync leaves nothing after Stop and programs the
// whole set again on the next Sync.
func TestProgrammer_StopThenSync(t *testing.T) {
	ctx := context.Background()
	bridge, allocator := newFakeBridge(), ct.NewZoneAllocator(nil)
	p := newTestProgrammer(t, bridge, allocator)
	desired := bound("web", "198.51.100.10", "192.0.2.11")
	require.NoError(t, p.Sync(ctx, []Bound{desired}))
	require.NoError(t, p.Stop(ctx))
	assert.Empty(t, bridge.flows)
	assert.Empty(t, bridge.groups)
	assert.Empty(t, allocator.Snapshot())
	require.NoError(t, p.Sync(ctx, []Bound{desired}))
	bridge.requireSame(t, allocator, desired)
}

func TestFreeGroupBlock(t *testing.T) {
	taken := map[uint32]struct{}{GroupIDBase: {}, GroupIDBase + 2: {}}
	id, err := freeGroupBlock(taken, 2)
	require.NoError(t, err)
	assert.Equal(t, GroupIDBase+3, id, "a block does not span a taken ID")

	for i := range uint32(groupIDSpace) {
		taken[GroupIDBase+i] = struct{}{}
	}
	delete(taken, GroupIDBase+groupIDSpace-1)
	id, err = freeGroupBlock(taken, 1)
	require.NoError(t, err)
	assert.Equal(t, uint32(GroupIDBase+groupIDSpace-1), id)
	_, err = freeGroupBlock(taken, 2)
	require.ErrorIs(t, err, errGroupIDExhausted, "a block does not leave the range")
}
