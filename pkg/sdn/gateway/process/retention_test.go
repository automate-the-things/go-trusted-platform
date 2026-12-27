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

package process

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	vnl "github.com/vishvananda/netlink"
)

const (
	testBgpProtocol     = 186
	testTunnelsProtocol = 187
)

func testProducers() []ProducerConfig {
	return []ProducerConfig{
		{Name: "bgp", Protocol: testBgpProtocol, RestartTime: 120 * time.Second, DeferralTime: 360 * time.Second, SelectionAllowance: 60 * time.Second},
		{Name: "tunnels", Protocol: testTunnelsProtocol, RestartTime: 30 * time.Second},
	}
}

func newTestRecord(t *testing.T) (*RetentionRecord, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "retention.json")
	r, err := LoadRetentionRecord(path, testProducers())
	if err != nil {
		t.Fatalf("LoadRetentionRecord: %v", err)
	}
	return r, path
}

func mustEntry(t *testing.T, r *RetentionRecord, name string) RetentionEntry {
	t.Helper()
	e, ok := r.Entry(name)
	if !ok {
		t.Fatalf("no entry for %q", name)
	}
	return e
}

// TestRetention_StartTransitionAnchorsOnce: the first supervisor start
// anchors every producer lost at S (unrecorded when it had no entry); a
// successor that reads the record back keeps S and the deadline however
// often it starts.
func TestRetention_StartTransitionAnchorsOnce(t *testing.T) {
	r, path := newTestRecord(t)
	s := 1000 * time.Second
	if err := r.StartTransition(s); err != nil {
		t.Fatalf("StartTransition: %v", err)
	}
	bgp := mustEntry(t, r, "bgp")
	if bgp.Phase != PhaseLost || bgp.Anchor != s || bgp.Deadline != s+120*time.Second || !bgp.Unrecorded {
		t.Fatalf("bgp after first start = %+v, want lost at S, deadline S+120s, unrecorded", bgp)
	}
	for i := 1; i <= 3; i++ {
		next, err := LoadRetentionRecord(path, testProducers())
		if err != nil {
			t.Fatalf("reload %d: %v", i, err)
		}
		later := s + time.Duration(i)*50*time.Second
		if err := next.StartTransition(later); err != nil {
			t.Fatalf("StartTransition %d: %v", i, err)
		}
		got := mustEntry(t, next, "bgp")
		if got.Anchor != s || got.Deadline != bgp.Deadline {
			t.Fatalf("start %d re-anchored bgp: %+v, want anchor %v deadline %v", i, got, s, bgp.Deadline)
		}
	}

	// An entry in sync is lost at the new S; its pairs are kept, frozen
	// while no rib runs, so unverifiable.
	r2, _ := newTestRecord(t)
	if err := r2.ApplyProducerReport(ProducerReport{Producer: "tunnels", Event: ProducerSynced, At: 10 * time.Second}); err != nil {
		t.Fatalf("synced: %v", err)
	}
	if err := r2.SetFamilyPair("tunnels", "inet", FamilyPair{Count: 2, Digest: "ab", Generation: 1}); err != nil {
		t.Fatalf("SetFamilyPair: %v", err)
	}
	if err := r2.StartTransition(s); err != nil {
		t.Fatalf("StartTransition: %v", err)
	}
	tun := mustEntry(t, r2, "tunnels")
	if tun.Phase != PhaseLost || tun.Anchor != s || tun.Unrecorded {
		t.Fatalf("tunnels in sync at start = %+v, want lost at S, recorded", tun)
	}
	if tun.Pairs["inet"].Count != 2 || !tun.Unverifiable["inet"] {
		t.Fatalf("tunnels pairs = %+v unverifiable = %v, want kept and unverifiable", tun.Pairs, tun.Unverifiable)
	}
}

// TestRetention_RibRestartsNeverExtend: rib deaths after a producer loss
// move no anchor, so the routes are due at L plus one restart time however
// often rib restarts; a re-registration keeps its G across rib restarts.
func TestRetention_RibRestartsNeverExtend(t *testing.T) {
	r, _ := newTestRecord(t)
	for _, p := range []string{"bgp", "tunnels"} {
		if err := r.ApplyProducerReport(ProducerReport{Producer: p, Event: ProducerSynced, At: time.Second}); err != nil {
			t.Fatalf("synced %s: %v", p, err)
		}
	}
	if _, err := r.NextRibLaunch(); err != nil {
		t.Fatalf("NextRibLaunch: %v", err)
	}
	l := 100 * time.Second
	if err := r.ProducerReaped("bgp", l); err != nil {
		t.Fatalf("ProducerReaped: %v", err)
	}
	for i := 1; i <= 5; i++ {
		if err := r.RibReaped(l + time.Duration(i)*10*time.Second); err != nil {
			t.Fatalf("RibReaped %d: %v", i, err)
		}
		if _, err := r.NextRibLaunch(); err != nil {
			t.Fatalf("NextRibLaunch %d: %v", i, err)
		}
	}
	bgp := mustEntry(t, r, "bgp")
	if bgp.Phase != PhaseLost || bgp.Anchor != l || bgp.Deadline != l+120*time.Second {
		t.Fatalf("bgp after rib restarts = %+v, want lost at %v due %v", bgp, l, l+120*time.Second)
	}
	// tunnels was in sync at the first rib death: lost there, and not later.
	tun := mustEntry(t, r, "tunnels")
	if tun.Anchor != l+10*time.Second {
		t.Fatalf("tunnels anchor = %v, want the first rib death %v", tun.Anchor, l+10*time.Second)
	}

	g := 150 * time.Second
	if err := r.ApplyProducerReport(ProducerReport{Producer: "bgp", Event: ProducerRegistered, At: g}); err != nil {
		t.Fatalf("registered: %v", err)
	}
	if err := r.RibReaped(g + time.Second); err != nil {
		t.Fatalf("RibReaped: %v", err)
	}
	// The producer re-registers with the successor rib: G stays.
	if err := r.ApplyProducerReport(ProducerReport{Producer: "bgp", Event: ProducerRegistered, At: g + 5*time.Second}); err != nil {
		t.Fatalf("registered again: %v", err)
	}
	bgp = mustEntry(t, r, "bgp")
	wantDeadline := g + 360*time.Second + 60*time.Second
	if bgp.Phase != PhaseRegistered || bgp.Anchor != g || bgp.Deadline != wantDeadline {
		t.Fatalf("bgp re-registered = %+v, want registered at %v due %v", bgp, g, wantDeadline)
	}

	args, err := r.NextRibLaunch()
	if err != nil {
		t.Fatalf("NextRibLaunch: %v", err)
	}
	want := []string{
		"--watch-generation=7",
		"bgp=registered,570000000",
		"tunnels=lost,140000000",
	}
	if !slices.Equal(args, want) {
		t.Fatalf("rib args = %q, want %q", args, want)
	}

	// A producer crash while re-registered is a new loss.
	if err := r.ProducerReaped("bgp", 200*time.Second); err != nil {
		t.Fatalf("ProducerReaped: %v", err)
	}
	if bgp = mustEntry(t, r, "bgp"); bgp.Phase != PhaseLost || bgp.Anchor != 200*time.Second {
		t.Fatalf("bgp reaped while re-registered = %+v, want lost at 200s", bgp)
	}
}

// TestRetention_RibLaunchArgumentsCarryTheRecord: unrecorded, the family
// pairs with their generation, unverifiable and invalid flags.
func TestRetention_RibLaunchArgumentsCarryTheRecord(t *testing.T) {
	r, _ := newTestRecord(t)
	if err := r.ApplyProducerReport(ProducerReport{Producer: "bgp", Event: ProducerSynced, At: time.Second}); err != nil {
		t.Fatalf("synced: %v", err)
	}
	if _, err := r.NextRibLaunch(); err != nil {
		t.Fatalf("NextRibLaunch: %v", err)
	}
	if err := r.SetFamilyPair("bgp", "inet", FamilyPair{Count: 3, Digest: "00ff", Generation: 1}); err != nil {
		t.Fatalf("SetFamilyPair: %v", err)
	}
	if err := r.SetFamilyPair("bgp", "inet6", FamilyPair{Count: 1, Digest: "aa", Generation: 1}); err != nil {
		t.Fatalf("SetFamilyPair: %v", err)
	}
	if err := r.ProducerReaped("bgp", 10*time.Second); err != nil {
		t.Fatalf("ProducerReaped: %v", err)
	}
	if err := r.SetInvalid("bgp", "inet6"); err != nil {
		t.Fatalf("SetInvalid: %v", err)
	}
	// A pair for a lost producer is ignored: the frozen pair stays.
	if err := r.SetFamilyPair("bgp", "inet", FamilyPair{Count: 0, Digest: "11", Generation: 1}); err != nil {
		t.Fatalf("SetFamilyPair frozen: %v", err)
	}
	if err := r.RibReaped(11 * time.Second); err != nil {
		t.Fatalf("RibReaped: %v", err)
	}
	if err := r.StartTransition(20 * time.Second); err != nil {
		t.Fatalf("StartTransition: %v", err)
	}
	args, err := r.NextRibLaunch()
	if err != nil {
		t.Fatalf("NextRibLaunch: %v", err)
	}
	want := []string{
		"--watch-generation=2",
		"bgp=lost,130000000,inet=3:00ff:1,inet6=1:aa:1,invalid=inet6",
		"tunnels=lost,50000000,unrecorded",
	}
	if !slices.Equal(args, want) {
		t.Fatalf("rib args = %q, want %q", args, want)
	}

	if err := r.ApplyProducerReport(ProducerReport{Producer: "nope", Event: ProducerSynced}); !errors.As(err, new(*ErrUnknownProducer)) {
		t.Fatalf("unknown producer err = %v, want ErrUnknownProducer", err)
	}
}

// TestRetention_RecordReadBackKeepsDeadline: a supervisor restart reads the
// record back with every phase, anchor, deadline, pair, flag and the watch
// generation as written.
func TestRetention_RecordReadBackKeepsDeadline(t *testing.T) {
	r, path := newTestRecord(t)
	if err := r.ApplyProducerReport(ProducerReport{Producer: "bgp", Event: ProducerSynced, At: time.Second}); err != nil {
		t.Fatalf("synced: %v", err)
	}
	if _, err := r.NextRibLaunch(); err != nil {
		t.Fatalf("NextRibLaunch: %v", err)
	}
	if err := r.SetFamilyPair("bgp", "inet", FamilyPair{Count: 4, Digest: "beef", Generation: 1}); err != nil {
		t.Fatalf("SetFamilyPair: %v", err)
	}
	if err := r.ApplyProducerReport(ProducerReport{Producer: "bgp", Event: ProducerDropped, At: 42 * time.Second}); err != nil {
		t.Fatalf("dropped: %v", err)
	}
	if err := r.SetInvalid("bgp", "inet"); err != nil {
		t.Fatalf("SetInvalid: %v", err)
	}
	before := mustEntry(t, r, "bgp")

	back, err := LoadRetentionRecord(path, testProducers())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	after := mustEntry(t, back, "bgp")
	if after.Phase != PhaseLost || after.Anchor != 42*time.Second || after.Deadline != before.Deadline {
		t.Fatalf("read back %+v, want lost at 42s due %v", after, before.Deadline)
	}
	if after.Pairs["inet"] != (FamilyPair{Count: 4, Digest: "beef", Generation: 1}) || !after.Invalid["inet"] {
		t.Fatalf("read back pairs %+v invalid %v", after.Pairs, after.Invalid)
	}
	if back.WatchGeneration() != 1 {
		t.Fatalf("watch generation = %d, want 1", back.WatchGeneration())
	}
	if _, err := LoadRetentionRecord(filepath.Join(t.TempDir(), "absent.json"), testProducers()); err != nil {
		t.Fatalf("missing record is empty, got %v", err)
	}
}

type fakeProtocolOps struct {
	routes        []vnl.Route
	rules         []vnl.Rule
	deletedRoutes []vnl.Route
	deletedRules  []vnl.Rule
	listFilters   []uint64
	listTables    []int
}

func (f *fakeProtocolOps) RouteListFiltered(family int, filter *vnl.Route, mask uint64) ([]vnl.Route, error) {
	f.listFilters = append(f.listFilters, mask)
	f.listTables = append(f.listTables, filter.Table)
	var out []vnl.Route
	for _, rt := range f.routes {
		if rt.Family != family {
			continue
		}
		if mask&vnl.RT_FILTER_PROTOCOL != 0 && rt.Protocol != filter.Protocol {
			continue
		}
		out = append(out, rt)
	}
	return out, nil
}

func (f *fakeProtocolOps) RouteDel(route *vnl.Route) error {
	f.deletedRoutes = append(f.deletedRoutes, *route)
	return nil
}

func (f *fakeProtocolOps) RuleList(family int) ([]vnl.Rule, error) {
	var out []vnl.Rule
	for _, r := range f.rules {
		if r.Family == family {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeProtocolOps) RuleDel(rule *vnl.Rule) error {
	f.deletedRules = append(f.deletedRules, *rule)
	return nil
}

// TestRetention_SupervisorDeletesOnlyProducerProtocol: at a lost producer's
// deadline, while no rib runs, the supervisor deletes the routes and rules
// under that producer's protocol number in every table and nothing else,
// drops its pairs, and deletes once.
func TestRetention_SupervisorDeletesOnlyProducerProtocol(t *testing.T) {
	r, _ := newTestRecord(t)
	for _, p := range []string{"bgp", "tunnels"} {
		if err := r.ApplyProducerReport(ProducerReport{Producer: p, Event: ProducerSynced, At: time.Second}); err != nil {
			t.Fatalf("synced %s: %v", p, err)
		}
	}
	if _, err := r.NextRibLaunch(); err != nil {
		t.Fatalf("NextRibLaunch: %v", err)
	}
	if err := r.SetFamilyPair("tunnels", "inet", FamilyPair{Count: 1, Digest: "aa", Generation: 1}); err != nil {
		t.Fatalf("SetFamilyPair: %v", err)
	}
	if err := r.RibReaped(100 * time.Second); err != nil {
		t.Fatalf("RibReaped: %v", err)
	}
	ops := &fakeProtocolOps{
		routes: []vnl.Route{
			{Family: vnl.FAMILY_V4, Table: 254, Protocol: testTunnelsProtocol},
			{Family: vnl.FAMILY_V4, Table: 100, Protocol: testTunnelsProtocol},
			{Family: vnl.FAMILY_V6, Table: 254, Protocol: testTunnelsProtocol},
			{Family: vnl.FAMILY_V4, Table: 254, Protocol: testBgpProtocol},
			{Family: vnl.FAMILY_V4, Table: 254, Protocol: 2},
		},
		rules: []vnl.Rule{
			{Family: vnl.FAMILY_V4, Table: 100, Protocol: testTunnelsProtocol},
			{Family: vnl.FAMILY_V4, Table: 101, Protocol: testBgpProtocol},
			{Family: vnl.FAMILY_V6, Table: 100, Protocol: 0},
		},
	}

	// Before the tunnels deadline (100s + 30s) nothing is due.
	if done, err := r.EnforceDeadlines(129*time.Second, ops); err != nil || len(done) != 0 || len(ops.deletedRoutes) != 0 {
		t.Fatalf("early enforce = %v, %v, deleted %d", done, err, len(ops.deletedRoutes))
	}
	done, err := r.EnforceDeadlines(130*time.Second, ops)
	if err != nil {
		t.Fatalf("EnforceDeadlines: %v", err)
	}
	if !slices.Equal(done, []string{"tunnels"}) {
		t.Fatalf("enforced %v, want [tunnels]", done)
	}
	if len(ops.deletedRoutes) != 3 || len(ops.deletedRules) != 1 {
		t.Fatalf("deleted %d routes %d rules, want 3 and 1", len(ops.deletedRoutes), len(ops.deletedRules))
	}
	for _, rt := range ops.deletedRoutes {
		if rt.Protocol != testTunnelsProtocol {
			t.Fatalf("deleted a route of protocol %d", rt.Protocol)
		}
	}
	// netlink skips every table but main unless RT_FILTER_TABLE is set
	// with RT_TABLE_UNSPEC, so the dump must ask for every table that way.
	for i, mask := range ops.listFilters {
		if mask&vnl.RT_FILTER_TABLE == 0 || ops.listTables[i] != 0 {
			t.Fatalf("route dump mask %#x table %d; want RT_FILTER_TABLE with RT_TABLE_UNSPEC", mask, ops.listTables[i])
		}
	}
	if ops.deletedRules[0].Protocol != testTunnelsProtocol {
		t.Fatalf("deleted a rule of protocol %d", ops.deletedRules[0].Protocol)
	}
	tun := mustEntry(t, r, "tunnels")
	if len(tun.Pairs) != 0 || !tun.Removed {
		t.Fatalf("tunnels after removal = %+v, want no pairs, removed", tun)
	}
	// Due once: a later pass deletes nothing more.
	ops.deletedRoutes, ops.deletedRules = nil, nil
	if done, err := r.EnforceDeadlines(200*time.Second, ops); err != nil || len(done) != 0 || len(ops.deletedRoutes) != 0 {
		t.Fatalf("second enforce = %v, %v, deleted %d", done, err, len(ops.deletedRoutes))
	}

	// While a rib runs, rib enforces: the supervisor refuses.
	if _, err := r.NextRibLaunch(); err != nil {
		t.Fatalf("NextRibLaunch: %v", err)
	}
	if _, err := r.EnforceDeadlines(1000*time.Second, ops); !errors.As(err, new(*ErrRibRunning)) {
		t.Fatalf("enforce while rib runs = %v, want ErrRibRunning", err)
	}
}
