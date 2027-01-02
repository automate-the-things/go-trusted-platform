// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
)

// errTableRefused is the failure the fakes inject.
var errTableRefused = errors.New("conntrack table refused")

// fakeConntrack is a conntrack table: each entry has a name, and a call
// removes those its matches select.
type fakeConntrack struct {
	mu      sync.Mutex
	entries map[string]*netlink.ConntrackFlow
	calls   [][]EntryMatch
	err     error

	// onDelete, when set, runs at the start of every call.
	onDelete func()
}

func (f *fakeConntrack) DeleteEntries(_ context.Context, matches []EntryMatch) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onDelete != nil {
		f.onDelete()
	}
	f.calls = append(f.calls, slices.Clone(matches))
	if f.err != nil {
		return f.err
	}
	for name, entry := range f.entries {
		if slices.ContainsFunc(matches, func(m EntryMatch) bool { return m.MatchConntrackFlow(entry) }) {
			delete(f.entries, name)
		}
	}
	return nil
}

func (f *fakeConntrack) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeConntrack) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// names returns the names of the entries left, sorted.
func (f *fakeConntrack) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.entries))
	for name := range f.entries {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// conntrackFlow is the entry of a connection from client to dst whose
// replies come from replySrc and go to replyDst.
func conntrackFlow(zone uint16, proto uint8, client, dst, replySrc, replyDst netip.AddrPort) *netlink.ConntrackFlow {
	return &netlink.ConntrackFlow{
		Zone: zone,
		Forward: netlink.IPTuple{
			Protocol: proto,
			SrcIP:    client.Addr().AsSlice(), SrcPort: client.Port(),
			DstIP: dst.Addr().AsSlice(), DstPort: dst.Port(),
		},
		Reverse: netlink.IPTuple{
			Protocol: proto,
			SrcIP:    replySrc.Addr().AsSlice(), SrcPort: replySrc.Port(),
			DstIP: replyDst.Addr().AsSlice(), DstPort: replyDst.Port(),
		},
	}
}

// retirementLab is a service with four VIPs, three of them on one address,
// and a hairpin connection to every backend in its conntrack table.
type retirementLab struct {
	svc       *Service
	conntrack *fakeConntrack
	ovs       *fakeOVS
	groups    *fakeGroups

	// web is the VIP under test.
	web VIP
}

func newRetirementLab(t *testing.T, f family) *retirementLab {
	t.Helper()
	web := f.vip()
	samePort := f.vip()
	samePort.Protocol = ProtocolUDP
	sameAddress := f.vip()
	sameAddress.Port = 80
	sameAddress.Backends = []Backend{{Address: f.addr("198.18.1.5"), Port: 8080}}
	vips := map[string]VIP{"web": web, "udp": samePort, "port80": sameAddress, "second": f.secondVIP()}

	deps, _, ovsClient, groups := testDeps(web, samePort, sameAddress, f.secondVIP())
	svc := startService(t, deps)
	table := deps.Conntrack.(*fakeConntrack)
	client := f.addrPort("198.18.3.3:40000")
	table.entries = make(map[string]*netlink.ConntrackFlow)
	for name, vip := range vips {
		proto := ipProtocols[vip.Protocol]
		address := netip.AddrPortFrom(vip.Address, vip.Port)
		for _, b := range vip.Backends {
			backend := b.addrPort()
			table.entries[name+" "+backend.String()+" connection"] =
				conntrackFlow(svc.connectionZone, proto, client, address, backend, client)
			table.entries[name+" "+backend.String()+" hairpin"] =
				conntrackFlow(svc.hairpinZone, proto, client, backend, backend, netip.AddrPortFrom(vip.Address, client.Port()))
		}
		// The same connections in a zone of another service.
		table.entries[name+" foreign"] = conntrackFlow(svc.connectionZone+svc.hairpinZone, proto, client, address, address, client)
	}
	require.Len(t, table.entries, 16)
	return &retirementLab{svc: svc, conntrack: table, ovs: ovsClient, groups: groups, web: web}
}

func (l *retirementLab) address() netip.AddrPort {
	return netip.AddrPortFrom(l.web.Address, l.web.Port)
}

// without returns the names of the entries that are there now, less those
// that start with one of the prefixes.
func (l *retirementLab) without(prefixes ...string) []string {
	return slices.DeleteFunc(l.conntrack.names(), func(name string) bool {
		return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
	})
}

// flowsNaming counts the flows on the bridge that match on text.
func (l *retirementLab) flowsNaming(text string) int {
	n := 0
	for _, flow := range l.ovs.flowsUnder(CookieLoadBalancer) {
		if strings.Contains(flow.Match, text) {
			n++
		}
	}
	return n
}

func (l *retirementLab) pending(t *testing.T) bool {
	t.Helper()
	status, err := l.svc.GetVIP(l.web.Protocol, l.address())
	require.NoError(t, err)
	return status.RemovalPending
}

func requireOpError(t *testing.T, err error, op string) {
	t.Helper()
	var opErr *OpError
	require.ErrorAs(t, err, &opErr)
	require.Equal(t, op, opErr.Op)
	require.ErrorIs(t, err, errTableRefused)
}

func TestRemoveVIPRemovesItsEntriesOnly(t *testing.T) {
	perFamily(t, testRemoveVIPRemovesItsEntriesOnly)
}

func testRemoveVIPRemovesItsEntriesOnly(t *testing.T, f family) {
	lab := newRetirementLab(t, f)
	status, err := lab.svc.GetVIP(ProtocolTCP, lab.address())
	require.NoError(t, err)
	want := lab.without("web 198", "web [")
	require.Len(t, want, 12)
	lab.conntrack.onDelete = func() {
		require.Zero(t, lab.flowsNaming("nw_proto=6,"+f.dst+"="+lab.web.Address.String()+",tp_dst=443"), "the VIP's flows go first")
		require.Equal(t, -1, lab.groups.bucketCount(status.GroupID), "the VIP's group goes first")
	}

	require.NoError(t, lab.svc.RemoveVIP(context.Background(), ProtocolTCP, lab.address()))

	require.Equal(t, want, lab.conntrack.names())
	require.Equal(t, [][]EntryMatch{{
		{Zone: lab.svc.connectionZone, Protocol: 6, OrigDst: lab.address()},
		{Zone: lab.svc.hairpinZone, Protocol: 6, OrigDst: f.addrPort("198.18.1.5:8443"), ReplyDst: lab.web.Address},
		{Zone: lab.svc.hairpinZone, Protocol: 6, OrigDst: f.addrPort("198.18.1.6:8443"), ReplyDst: lab.web.Address},
	}}, lab.conntrack.calls)
	_, err = lab.svc.GetVIP(ProtocolTCP, lab.address())
	require.ErrorIs(t, err, ErrVIPNotFound)
}

func TestSetBackendsRemovesTheEntriesOfARetiredBackendOnly(t *testing.T) {
	perFamily(t, testSetBackendsRemovesTheEntriesOfARetiredBackendOnly)
}

func testSetBackendsRemovesTheEntriesOfARetiredBackendOnly(t *testing.T, f family) {
	lab := newRetirementLab(t, f)
	ctx := context.Background()
	status, err := lab.svc.GetVIP(ProtocolTCP, lab.address())
	require.NoError(t, err)
	retired := f.addrPort("198.18.1.5:8443")
	want := lab.without("web " + retired.String())
	require.Len(t, want, 14)
	lab.conntrack.onDelete = func() {
		require.Zero(t, lab.flowsNaming("nw_proto=6,"+f.src+"="+retired.Addr().String()+",tp_src=8443"), "the backend's reply flows go first")
		require.Equal(t, 1, lab.groups.bucketCount(status.GroupID), "the group no longer selects the backend")
	}

	// An unhealthy backend keeps its connections, and a set that keeps every
	// backend removes none.
	require.NoError(t, lab.svc.SetBackendHealth(ctx, ProtocolTCP, lab.address(), retired, false))
	require.NoError(t, lab.svc.SetBackends(ctx, ProtocolTCP, lab.address(), lab.web.Backends))
	require.Zero(t, lab.conntrack.callCount())

	require.NoError(t, lab.svc.SetBackends(ctx, ProtocolTCP, lab.address(), lab.web.Backends[1:]))

	require.Equal(t, want, lab.conntrack.names())
	require.Equal(t, [][]EntryMatch{{
		{Zone: lab.svc.connectionZone, Protocol: 6, OrigDst: lab.address(), ReplySrc: retired},
		{Zone: lab.svc.hairpinZone, Protocol: 6, OrigDst: retired, ReplyDst: lab.web.Address},
	}}, lab.conntrack.calls)
	require.False(t, lab.pending(t))
}

// TestAFailedVIPRemovalIsCompletedByTheNextCall: a VIP whose entries could
// not be removed is out of the datapath, still listed, and every call on it
// completes the removal first.
func TestAFailedVIPRemovalIsCompletedByTheNextCall(t *testing.T) {
	perFamily(t, testAFailedVIPRemovalIsCompletedByTheNextCall)
}

func testAFailedVIPRemovalIsCompletedByTheNextCall(t *testing.T, f family) {
	ctx := context.Background()
	backends := f.vip().Backends
	tests := []struct {
		name string
		// again is the next call, and serves whether the VIP is back after it.
		again  func(*retirementLab) error
		serves bool
	}{
		{"RemoveVIP", func(l *retirementLab) error { return l.svc.RemoveVIP(ctx, ProtocolTCP, l.address()) }, false},
		{"Reconcile", func(l *retirementLab) error { return l.svc.Reconcile(ctx) }, false},
		{"AddVIP", func(l *retirementLab) error { return l.svc.AddVIP(ctx, l.web) }, true},
		{"SetBackends", func(l *retirementLab) error {
			return l.svc.SetBackends(ctx, ProtocolTCP, l.address(), backends)
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lab := newRetirementLab(t, f)
			before := lab.conntrack.names()
			want := lab.without("web 198", "web [")
			divert := "nw_proto=6," + f.dst + "=" + lab.web.Address.String() + ",tp_dst=443"

			lab.conntrack.setErr(errTableRefused)
			requireOpError(t, lab.svc.RemoveVIP(ctx, ProtocolTCP, lab.address()), "conntrack")
			require.True(t, lab.pending(t))
			require.Zero(t, lab.flowsNaming(divert))

			// The backends are not free while their entries are there.
			taker := f.secondVIP()
			taker.Port, taker.Backends = 8000, backends
			require.ErrorIs(t, lab.svc.AddVIP(ctx, taker), ErrBackendInUse)

			// A second failure leaves the same state.
			require.ErrorIs(t, tt.again(lab), errTableRefused)
			require.True(t, lab.pending(t))
			require.Zero(t, lab.flowsNaming(divert), "nothing of the VIP is installed again before its removal is done")
			require.Equal(t, before, lab.conntrack.names())

			lab.conntrack.setErr(nil)
			require.NoError(t, tt.again(lab))
			require.Equal(t, want, lab.conntrack.names())
			status, err := lab.svc.GetVIP(ProtocolTCP, lab.address())
			if !tt.serves {
				require.ErrorIs(t, err, ErrVIPNotFound)
				require.NoError(t, lab.svc.AddVIP(ctx, taker))
				return
			}
			require.NoError(t, err)
			require.False(t, status.RemovalPending)
			require.Len(t, status.Backends, 2)
			require.Equal(t, 2, lab.groups.bucketCount(status.GroupID))
			require.NotZero(t, lab.flowsNaming(divert))
		})
	}
}

func TestAFailedBackendRemovalIsCompletedByTheNextCall(t *testing.T) {
	perFamily(t, testAFailedBackendRemovalIsCompletedByTheNextCall)
}

func testAFailedBackendRemovalIsCompletedByTheNextCall(t *testing.T, f family) {
	ctx := context.Background()
	remaining := f.vip().Backends[1:]
	retired := f.addrPort("198.18.1.5:8443")
	tests := []struct {
		name  string
		again func(*retirementLab) error
		// gone are the entries the completed call has removed.
		gone []string
	}{
		{"SetBackends", func(l *retirementLab) error {
			return l.svc.SetBackends(ctx, ProtocolTCP, l.address(), remaining)
		}, []string{"web " + retired.String()}},
		{"Reconcile", func(l *retirementLab) error { return l.svc.Reconcile(ctx) }, []string{"web " + retired.String()}},
		{"RemoveVIP", func(l *retirementLab) error {
			return l.svc.RemoveVIP(ctx, ProtocolTCP, l.address())
		}, []string{"web 198", "web ["}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lab := newRetirementLab(t, f)
			want := lab.without(tt.gone...)

			lab.conntrack.setErr(errTableRefused)
			requireOpError(t, lab.svc.SetBackends(ctx, ProtocolTCP, lab.address(), remaining), "conntrack")

			// The new set serves, and the retired backend is not free yet.
			status, err := lab.svc.GetVIP(ProtocolTCP, lab.address())
			require.NoError(t, err)
			require.True(t, status.RemovalPending)
			require.Len(t, status.Backends, 1)
			require.Equal(t, 1, lab.groups.bucketCount(status.GroupID))
			taker := f.secondVIP()
			taker.Port, taker.Backends = 8000, f.vip().Backends[:1]
			require.ErrorIs(t, lab.svc.AddVIP(ctx, taker), ErrBackendInUse)

			require.ErrorIs(t, tt.again(lab), errTableRefused)
			require.True(t, lab.pending(t))

			lab.conntrack.setErr(nil)
			require.NoError(t, tt.again(lab))
			require.Equal(t, want, lab.conntrack.names())
			require.NoError(t, lab.svc.AddVIP(ctx, taker))
		})
	}

	t.Run("the backend comes back", func(t *testing.T) {
		lab := newRetirementLab(t, f)
		before := lab.conntrack.names()
		lab.conntrack.setErr(errTableRefused)
		require.Error(t, lab.svc.SetBackends(ctx, ProtocolTCP, lab.address(), remaining))
		lab.conntrack.setErr(nil)
		require.NoError(t, lab.svc.SetBackends(ctx, ProtocolTCP, lab.address(), lab.web.Backends))
		require.False(t, lab.pending(t))
		require.Equal(t, before, lab.conntrack.names(), "a backend that serves again keeps its connections")
	})
}

// TestAFailedFlowDeleteIsCompletedByTheNextCall: the entries stay until the
// flows that could renew them are out.
func TestAFailedFlowDeleteIsCompletedByTheNextCall(t *testing.T) {
	perFamily(t, testAFailedFlowDeleteIsCompletedByTheNextCall)
}

func testAFailedFlowDeleteIsCompletedByTheNextCall(t *testing.T, f family) {
	ctx := context.Background()
	lab := newRetirementLab(t, f)
	retired := f.addrPort("198.18.1.5:8443")
	replyFlows := "nw_proto=6," + f.src + "=" + retired.Addr().String() + ",tp_src=8443"
	want := lab.without("web " + retired.String())

	lab.ovs.strictErr = errTableRefused
	requireOpError(t, lab.svc.SetBackends(ctx, ProtocolTCP, lab.address(), lab.web.Backends[1:]), "delete")
	require.Zero(t, lab.conntrack.callCount())
	require.True(t, lab.pending(t))
	require.NotZero(t, lab.flowsNaming(replyFlows))

	lab.ovs.strictErr = nil
	require.NoError(t, lab.svc.Reconcile(ctx))
	require.Zero(t, lab.flowsNaming(replyFlows))
	require.Equal(t, want, lab.conntrack.names())
	require.False(t, lab.pending(t))
}

// TestAFailedGroupUpdateRetiresNoBackend: the rolled-back set keeps every
// connection, and an earlier removal that failed is still pending.
func TestAFailedGroupUpdateRetiresNoBackend(t *testing.T) {
	perFamily(t, testAFailedGroupUpdateRetiresNoBackend)
}

func testAFailedGroupUpdateRetiresNoBackend(t *testing.T, f family) {
	ctx := context.Background()
	lab := newRetirementLab(t, f)

	lab.groups.modErr = errTableRefused
	requireOpError(t, lab.svc.SetBackends(ctx, ProtocolTCP, lab.address(), lab.web.Backends[1:]), "group-modify")
	require.Zero(t, lab.conntrack.callCount())
	require.False(t, lab.pending(t))

	lab.groups.modErr = nil
	lab.conntrack.setErr(errTableRefused)
	require.Error(t, lab.svc.SetBackends(ctx, ProtocolTCP, lab.address(), lab.web.Backends[1:]))
	lab.conntrack.setErr(nil)
	lab.groups.modErr = errTableRefused
	requireOpError(t, lab.svc.SetBackends(ctx, ProtocolTCP, lab.address(), lab.web.Backends), "group-modify")
	require.True(t, lab.pending(t))
	lab.groups.modErr = nil
	want := lab.without("web " + f.addrPort("198.18.1.5:8443").String())
	require.NoError(t, lab.svc.Reconcile(ctx))
	require.Equal(t, want, lab.conntrack.names())
}

func TestEntryMatch(t *testing.T) { perFamily(t, testEntryMatch) }

func testEntryMatch(t *testing.T, f family) {
	client, vip, backend := f.addrPort("198.18.3.3:40000"), f.addrPort("198.19.100.10:443"), f.addrPort("198.18.1.5:8443")
	entry := conntrackFlow(7, 6, client, vip, backend, client)
	full := EntryMatch{Zone: 7, Protocol: 6, OrigDst: vip, ReplySrc: backend, ReplyDst: client.Addr()}
	tests := []struct {
		name   string
		mutate func(*EntryMatch)
		want   bool
	}{
		{"every field", func(*EntryMatch) {}, true},
		{"required fields only", func(m *EntryMatch) { m.ReplySrc, m.ReplyDst = netip.AddrPort{}, netip.Addr{} }, true},
		{"other zone", func(m *EntryMatch) { m.Zone = 8 }, false},
		{"other protocol", func(m *EntryMatch) { m.Protocol = 17 }, false},
		{"other VIP address", func(m *EntryMatch) { m.OrigDst = f.addrPort("198.19.100.11:443") }, false},
		{"other VIP port", func(m *EntryMatch) { m.OrigDst = f.addrPort("198.19.100.10:80") }, false},
		{"other backend address", func(m *EntryMatch) { m.ReplySrc = f.addrPort("198.18.1.6:8443") }, false},
		{"other backend port", func(m *EntryMatch) { m.ReplySrc = f.addrPort("198.18.1.5:8444") }, false},
		{"other reply destination", func(m *EntryMatch) { m.ReplyDst = f.addr("198.18.3.4") }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			match := full
			tt.mutate(&match)
			require.NoError(t, match.validate())
			require.Equal(t, tt.want, match.MatchConntrackFlow(entry))
		})
	}
	require.False(t, full.MatchConntrackFlow(&netlink.ConntrackFlow{Zone: 7, Forward: netlink.IPTuple{Protocol: 6}}),
		"an entry without addresses matches nothing")
}

func TestKernelConntrack(t *testing.T) { perFamily(t, testKernelConntrack) }

func testKernelConntrack(t *testing.T, f family) {
	ctx := context.Background()
	match := EntryMatch{Zone: 7, Protocol: 6, OrigDst: f.addrPort("198.19.100.10:443")}
	hairpin := EntryMatch{Zone: 8, Protocol: 6, OrigDst: f.addrPort("198.18.1.5:8443"), ReplyDst: f.addr("198.19.100.10")}
	wantFamily := netlink.InetFamily(netlink.FAMILY_V4)
	if f.v6 {
		wantFamily = netlink.InetFamily(netlink.FAMILY_V6)
	}
	// answering returns a table that gives each call the next of the errors.
	answering := func(calls *int, errs ...error) *kernelConntrack {
		return &kernelConntrack{deleteFilters: func(table netlink.ConntrackTableType, family netlink.InetFamily, filters ...netlink.CustomConntrackFilter) (uint, error) {
			require.Equal(t, netlink.ConntrackTableType(netlink.ConntrackTable), table)
			require.Equal(t, wantFamily, family)
			require.Equal(t, []netlink.CustomConntrackFilter{match, hairpin}, filters)
			err := errs[min(*calls, len(errs)-1)]
			*calls++
			return 0, err
		}}
	}
	tests := []struct {
		name      string
		errs      []error
		want      error
		wantCalls int
	}{
		{"nothing matched is no error", []error{nil}, nil, 1},
		{"a failure is returned", []error{errTableRefused}, errTableRefused, 1},
		{"a table that changed is read again", []error{netlink.ErrDumpInterrupted, nil}, nil, 2},
		{"a table that keeps changing is an error", []error{netlink.ErrDumpInterrupted}, netlink.ErrDumpInterrupted, maxConntrackDumps},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			require.ErrorIs(t, answering(&calls, tt.errs...).DeleteEntries(ctx, []EntryMatch{match, hairpin}), tt.want)
			require.Equal(t, tt.wantCalls, calls)
		})
	}

	t.Run("no call to the kernel", func(t *testing.T) {
		calls := 0
		table := answering(&calls, nil)
		require.NoError(t, table.DeleteEntries(ctx, nil))
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		require.ErrorIs(t, table.DeleteEntries(cancelled, []EntryMatch{match, hairpin}), context.Canceled)
		for name, mutate := range map[string]func(*EntryMatch){
			"zone":        func(m *EntryMatch) { m.Zone = 0 },
			"protocol":    func(m *EntryMatch) { m.Protocol = 0 },
			"destination": func(m *EntryMatch) { m.OrigDst = netip.AddrPort{} },
			"port":        func(m *EntryMatch) { m.OrigDst = netip.AddrPortFrom(m.OrigDst.Addr(), 0) },
		} {
			unbounded := match
			mutate(&unbounded)
			require.ErrorIs(t, table.DeleteEntries(ctx, []EntryMatch{match, unbounded}), ErrUnboundedEntryMatch, name)
		}
		require.Zero(t, calls)
	})
}
