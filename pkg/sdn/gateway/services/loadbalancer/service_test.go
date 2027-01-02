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
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ct"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/modes"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

// fakeController records installed flow batches and injects failures.
type fakeController struct {
	mu         sync.Mutex
	batches    [][]zoneflows.FlowRule
	installErr error
	// failOnCall fails only the n-th InstallFlows call (1-based) with
	// installErr; zero fails every call while installErr is set.
	failOnCall int
	calls      int
	// bridge, when set, receives every installed batch.
	bridge *fakeOVS
}

func (f *fakeController) InstallFlow(bridgeName string, priority int, match string, actions string) error {
	return f.InstallFlows(bridgeName, []zoneflows.FlowRule{{Priority: priority, Match: match, Actions: actions}})
}

func (f *fakeController) InstallFlows(bridgeName string, rules []zoneflows.FlowRule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.installErr != nil && (f.failOnCall == 0 || f.failOnCall == f.calls) {
		return f.installErr
	}
	f.batches = append(f.batches, rules)
	if f.bridge != nil {
		f.bridge.install(rules)
	}
	return nil
}

func (f *fakeController) DeleteFlow(bridgeName string, match string) error { return nil }
func (f *fakeController) DeleteFlowsByPortKeepHold(bridgeName, portID string) error {
	return f.DeleteFlowsByPort(bridgeName, portID)
}
func (f *fakeController) DeleteHoldFlow(string, string) error { return nil }

func (f *fakeController) DeleteFlowsByPort(bridgeName string, portID string) error { return nil }
func (f *fakeController) ListFlows(bridgeName string) ([]string, error)            { return nil, nil }

// allRules flattens the recorded batches.
func (f *fakeController) allRules() []zoneflows.FlowRule {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []zoneflows.FlowRule
	for _, batch := range f.batches {
		out = append(out, batch...)
	}
	return out
}

// fakeOVS overrides only the client methods the service uses; any other
// call panics via the embedded nil interface, flagging an unexpected
// dependency.
type fakeOVS struct {
	ovs.ClientInterface

	mu sync.Mutex
	// flows is the bridge's flow table: the controller's installs land in
	// it with OFPFC_ADD semantics, deletes remove from it and GetFlowStats
	// reads it, so a Start's generation sweep runs against real state.
	flows         []*ovs.Flow
	statsErr      error
	strictDeletes []*ovs.FlowMod
	cookieDeletes []uint64
	strictErr     error
	cookieErr     error
}

// cookieOf parses a "0x%x" flow cookie; anything else reads as zero.
func cookieOf(cookie string) uint64 {
	var c uint64
	if _, err := fmt.Sscanf(cookie, "0x%x", &c); err != nil {
		return 0
	}
	return c
}

// install applies OFPFC_ADD: a rule replaces the flow of identical
// (table, priority, match), cookie included, and is appended otherwise.
func (f *fakeOVS) install(rules []zoneflows.FlowRule) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rule := range rules {
		flow := &ovs.Flow{Table: rule.Table, Priority: rule.Priority, Match: rule.Match, Actions: rule.Actions, Cookie: rule.Cookie}
		replaced := false
		for i, existing := range f.flows {
			if existing.Table == rule.Table && existing.Priority == rule.Priority && existing.Match == rule.Match {
				f.flows[i] = flow
				replaced = true
				break
			}
		}
		if !replaced {
			f.flows = append(f.flows, flow)
		}
	}
}

// seed puts a flow on the bridge as another process would have.
func (f *fakeOVS) seed(flow *ovs.Flow) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flows = append(f.flows, flow)
}

// flowsUnder returns the flows on the bridge whose cookie carries owner.
func (f *fakeOVS) flowsUnder(owner uint64) []*ovs.Flow {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*ovs.Flow
	for _, flow := range f.flows {
		if cookieOf(flow.Cookie)&CookieMask == owner {
			out = append(out, flow)
		}
	}
	return out
}

func (f *fakeOVS) GetFlowStats(ctx context.Context, bridgeName string, match string) ([]*ovs.Flow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statsErr != nil {
		return nil, f.statsErr
	}
	var cookie, mask uint64
	if _, err := fmt.Sscanf(match, "cookie=0x%x/0x%x", &cookie, &mask); err != nil {
		return nil, err
	}
	var out []*ovs.Flow
	for _, flow := range f.flows {
		if cookieOf(flow.Cookie)&mask == cookie&mask {
			copied := *flow
			out = append(out, &copied)
		}
	}
	return out, nil
}

func (f *fakeOVS) DeleteFlowStrict(ctx context.Context, bridgeName string, flow *ovs.FlowMod) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.strictErr != nil {
		return f.strictErr
	}
	f.strictDeletes = append(f.strictDeletes, flow)
	kept := f.flows[:0]
	for _, existing := range f.flows {
		if existing.Table != flow.Table || existing.Priority != flow.Priority || existing.Match != flow.Match {
			kept = append(kept, existing)
		}
	}
	f.flows = kept
	return nil
}

func (f *fakeOVS) DeleteFlowsByCookie(ctx context.Context, bridgeName string, cookie, cookieMask uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cookieErr != nil {
		return f.cookieErr
	}
	f.cookieDeletes = append(f.cookieDeletes, cookie)
	kept := f.flows[:0]
	for _, flow := range f.flows {
		if cookieOf(flow.Cookie)&cookieMask != cookie&cookieMask {
			kept = append(kept, flow)
		}
	}
	f.flows = kept
	return nil
}

// fakeGroups records group table programming and injects failures.
type fakeGroups struct {
	mu        sync.Mutex
	groups    map[uint32]*openflow.GroupMod
	descs     []openflow.GroupDesc
	addErr    error
	failAddOn int // fail only the n-th AddGroup (1-based); zero fails every one
	addCalls  int
	failDelOn int // fail only the n-th DeleteGroup (1-based); zero fails every one
	delCalls  int
	modErr    error
	delErr    error
	descErr   error
	deleted   []uint32
	modifies  int
	additions int
}

func newFakeGroups() *fakeGroups {
	return &fakeGroups{groups: make(map[uint32]*openflow.GroupMod)}
}

func (f *fakeGroups) AddGroup(ctx context.Context, bridgeName string, group *openflow.GroupMod) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addCalls++
	if f.addErr != nil && (f.failAddOn == 0 || f.failAddOn == f.addCalls) {
		return f.addErr
	}
	f.groups[group.GroupID] = group
	f.additions++
	return nil
}

func (f *fakeGroups) ModifyGroup(ctx context.Context, bridgeName string, group *openflow.GroupMod) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.modErr != nil {
		return f.modErr
	}
	f.groups[group.GroupID] = group
	f.modifies++
	return nil
}

func (f *fakeGroups) DeleteGroup(ctx context.Context, bridgeName string, groupID uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delCalls++
	if f.delErr != nil && (f.failDelOn == 0 || f.failDelOn == f.delCalls) {
		return f.delErr
	}
	delete(f.groups, groupID)
	f.deleted = append(f.deleted, groupID)
	return nil
}

func (f *fakeGroups) GetGroupDesc(ctx context.Context, bridgeName string) ([]openflow.GroupDesc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.descErr != nil {
		return nil, f.descErr
	}
	return f.descs, nil
}

// bucketCount returns the bucket count of a programmed group.
func (f *fakeGroups) bucketCount(groupID uint32) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	g, ok := f.groups[groupID]
	if !ok {
		return -1
	}
	return len(g.Buckets)
}

// testVIP builds a two-backend TCP VIP.
func testVIP() VIP {
	return VIP{
		Address:  netip.MustParseAddr("198.19.100.10"),
		Port:     443,
		Protocol: ProtocolTCP,
		Backends: []Backend{
			{Address: netip.MustParseAddr("198.18.1.5"), Port: 8443, Weight: 2},
			{Address: netip.MustParseAddr("198.18.1.6"), Port: 8443},
		},
	}
}

// family is one IP version of the suites. A test writes its addresses in IPv4
// and gets them in the version it runs for, so both versions meet the same
// assertions.
type family struct {
	v6 bool

	// ethType, src and dst are the match names the flows must have.
	ethType, src, dst string
}

var (
	ipv4 = family{ethType: "0x0800", src: "nw_src", dst: "nw_dst"}
	ipv6 = family{v6: true, ethType: "0x86dd", src: "ipv6_src", dst: "ipv6_dst"}
)

// perFamily runs a test for each IP version.
func perFamily(t *testing.T, test func(*testing.T, family)) {
	t.Helper()
	t.Run("ipv4", func(t *testing.T) { test(t, ipv4) })
	t.Run("ipv6", func(t *testing.T) { test(t, ipv6) })
}

// other returns the other IP version.
func (f family) other() family {
	if f.v6 {
		return ipv4
	}
	return ipv6
}

// addr maps an IPv4 address: a.b.c.d is 2001:db8:b:c::d in IPv6.
func (f family) addr(v4 string) netip.Addr {
	addr := netip.MustParseAddr(v4)
	if !f.v6 {
		return addr
	}
	o := addr.As4()
	return netip.MustParseAddr(fmt.Sprintf("2001:db8:%d:%d::%d", o[1], o[2], o[3]))
}

func (f family) addrPort(v4 string) netip.AddrPort {
	ap := netip.MustParseAddrPort(v4)
	return netip.AddrPortFrom(f.addr(ap.Addr().String()), ap.Port())
}

// prefix maps an IPv4 /24 to an IPv6 /64.
func (f family) prefix(v4 string) netip.Prefix {
	prefix := netip.MustParsePrefix(v4)
	if !f.v6 {
		return prefix
	}
	return netip.PrefixFrom(f.addr(prefix.Addr().String()), 64)
}

// natText is an address as a nat() argument has it.
func (f family) natText(v4 string) string {
	if f.v6 {
		return "[" + f.addr(v4).String() + "]"
	}
	return v4
}

// mapped returns a VIP written in IPv4 in the family's version.
func (f family) mapped(v VIP) VIP {
	v.Address = f.addr(v.Address.String())
	for i := range v.Backends {
		v.Backends[i].Address = f.addr(v.Backends[i].Address.String())
	}
	return v
}

func (f family) vip() VIP       { return f.mapped(testVIP()) }
func (f family) secondVIP() VIP { return f.mapped(secondVIP()) }

// testDeps builds a full fake dependency set with one configured VIP.
func testDeps(vips ...VIP) (Deps, *fakeController, *fakeOVS, *fakeGroups) {
	ovsClient := &fakeOVS{}
	controller := &fakeController{bridge: ovsClient}
	groups := newFakeGroups()
	deps := Deps{
		Controller: controller,
		OVS:        ovsClient,
		Groups:     groups,
		Conntrack:  &fakeConntrack{},
		Allocator:  ct.NewZoneAllocator(nil),
		Config: Config{
			Bridge:              "br-test",
			Algorithm:           AlgorithmHash,
			HealthCheckInterval: time.Hour,
			HealthCheckTimeout:  time.Second,
			MaxBackends:         8,
			VIPs:                vips,
		},
	}
	return deps, controller, ovsClient, groups
}

// startService builds and starts a service, failing the test on error.
func startService(t *testing.T, deps Deps) *Service {
	t.Helper()
	svc, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		if svc.Active() {
			if err := svc.Stop(context.Background()); err != nil {
				t.Fatalf("Stop: %v", err)
			}
		}
	})
	return svc
}

func TestNewValidatesDeps(t *testing.T) {
	base, _, _, _ := testDeps()

	tests := []struct {
		name    string
		mutate  func(*Deps)
		wantErr error
	}{
		{"nil controller", func(d *Deps) { d.Controller = nil }, ErrNilController},
		{"nil ovs", func(d *Deps) { d.OVS = nil }, ErrNilOVSClient},
		{"nil groups", func(d *Deps) { d.Groups = nil }, ErrNilGroupClient},
		{"nil conntrack", func(d *Deps) { d.Conntrack = nil }, ErrNilConntrack},
		{"nil allocator", func(d *Deps) { d.Allocator = nil }, ErrNilAllocator},
		{"empty bridge", func(d *Deps) { d.Config.Bridge = "" }, ErrEmptyBridge},
		{"bad algorithm", func(d *Deps) { d.Config.Algorithm = "least-conn" }, ErrAlgorithmUnsupported},
		{"bad health check", func(d *Deps) { d.Config.HealthCheckTimeout = 0 }, ErrInvalidHealthCheck},
		{"inverted health check", func(d *Deps) {
			d.Config.HealthCheckInterval = time.Second
			d.Config.HealthCheckTimeout = time.Second
		}, ErrInvalidHealthCheck},
		{"negative rise", func(d *Deps) { d.Config.Rise = -1 }, ErrInvalidHealthCheck},
		{"bad max backends", func(d *Deps) { d.Config.MaxBackends = -1 }, ErrInvalidMaxBackends},
		{"invalid vip", func(d *Deps) { d.Config.VIPs = []VIP{{}} }, ErrInvalidVIPAddress},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deps := base
			tt.mutate(&deps)
			if _, err := New(deps); !errors.Is(err, tt.wantErr) {
				t.Fatalf("New error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestNewAppliesDefaults(t *testing.T) {
	deps, _, _, _ := testDeps()
	deps.Config.Algorithm = ""
	svc, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if svc.cfg.Algorithm != AlgorithmHash {
		t.Errorf("Algorithm = %q, want %q", svc.cfg.Algorithm, AlgorithmHash)
	}
	if svc.cfg.Rise != DefaultRise || svc.cfg.Fall != DefaultFall {
		t.Errorf("Rise/Fall = %d/%d, want %d/%d", svc.cfg.Rise, svc.cfg.Fall, DefaultRise, DefaultFall)
	}
}

func TestStartInstallsPipeline(t *testing.T) { perFamily(t, testStartInstallsPipeline) }

func testStartInstallsPipeline(t *testing.T, f family) {
	deps, controller, _, groups := testDeps(f.vip())
	svc := startService(t, deps)

	rules := controller.allRules()

	// Gate: table 10 priority 3 -> table 20, installed last.
	last := rules[len(rules)-1]
	if last.Table != 10 || last.Priority != lbGatePriority || last.Actions != "goto_table:20" {
		t.Errorf("gate rule = %+v", last)
	}

	var haveDivert, haveDispatch, haveMissT26 bool
	for _, r := range rules {
		if r.Table == 20 && r.Priority == prioLBDivert &&
			strings.Contains(r.Match, "dl_type="+f.ethType+",nw_proto=6,"+f.dst+"="+f.addr("198.19.100.10").String()+",") && strings.Contains(r.Match, "tp_dst=443") {
			haveDivert = true
			if !strings.Contains(r.Actions, "ct(table=26,zone=") || !strings.HasSuffix(r.Actions, ",nat)") {
				t.Errorf("divert actions = %q", r.Actions)
			}
		}
		if r.Table == 26 && r.Priority == prioLBDispatch && strings.HasPrefix(r.Match, "ct_state=+new+trk,") {
			haveDispatch = true
			if !strings.HasPrefix(r.Actions, "group:") {
				t.Errorf("dispatch actions = %q", r.Actions)
			}
		}
		// The table-20 miss is the gateway pipeline's; a load balancer
		// copy is the same OpenFlow flow, which its Stop would delete
		// from under every other service gating into table 20 (#614).
		if r.Table == 20 && r.Match == "" {
			t.Errorf("load balancer installs an empty-match table-20 flow %+v; the miss belongs to the pipeline", r)
		}
		if r.Table == 26 && r.Priority == prioLBMissT26 && r.Actions == "drop" {
			haveMissT26 = true
		}
		if c := cookieOf(r.Cookie); c&CookieMask != CookieLoadBalancer || c&^CookieMask == 0 {
			t.Errorf("rule %+v missing LB cookie with a generation", r)
		}
	}
	if !haveDivert || !haveDispatch || !haveMissT26 {
		t.Errorf("missing pipeline flows: divert=%v dispatch=%v missT26=%v",
			haveDivert, haveDispatch, haveMissT26)
	}
	assertReplyPath(t, f, svc, rules, f.vip())

	// One select group with one bucket per backend.
	status, err := svc.GetVIP(ProtocolTCP, f.addrPort("198.19.100.10:443"))
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}
	if status.GroupID&GroupIDMask != GroupIDBase {
		t.Errorf("group ID 0x%x outside LB range", status.GroupID)
	}
	if got := groups.bucketCount(status.GroupID); got != 2 {
		t.Errorf("bucket count = %d, want 2", got)
	}
	if status.CTZone == 0 {
		t.Error("CT zone not allocated")
	}
}

func TestStartErrors(t *testing.T) { perFamily(t, testStartErrors) }

func testStartErrors(t *testing.T, f family) {
	t.Run("already started", func(t *testing.T) {
		deps, _, _, _ := testDeps()
		svc := startService(t, deps)
		if err := svc.Start(context.Background()); !errors.Is(err, ErrAlreadyStarted) {
			t.Fatalf("Start = %v, want ErrAlreadyStarted", err)
		}
	})

	t.Run("group desc failure", func(t *testing.T) {
		deps, _, _, groups := testDeps()
		groups.descErr = errors.New("of down")
		svc, err := New(deps)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		var opErr *OpError
		if err := svc.Start(context.Background()); !errors.As(err, &opErr) || opErr.Op != "group-desc" {
			t.Fatalf("Start = %v, want group-desc OpError", err)
		}
	})

	t.Run("group add failure", func(t *testing.T) {
		deps, _, _, groups := testDeps(f.vip())
		groups.addErr = errors.New("group rejected")
		svc, err := New(deps)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		var opErr *OpError
		if err := svc.Start(context.Background()); !errors.As(err, &opErr) || opErr.Op != "group-add" {
			t.Fatalf("Start = %v, want group-add OpError", err)
		}
	})

	t.Run("flow install failure", func(t *testing.T) {
		deps, controller, _, _ := testDeps(f.vip())
		controller.installErr = errors.New("switch rejected")
		svc, err := New(deps)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		var opErr *OpError
		if err := svc.Start(context.Background()); !errors.As(err, &opErr) || opErr.Op != "install" {
			t.Fatalf("Start = %v, want install OpError", err)
		}
	})

	t.Run("sweep failure", func(t *testing.T) {
		deps, _, ovsClient, _ := testDeps(f.vip())
		statsErr := errors.New("flow stats unavailable")
		ovsClient.statsErr = statsErr
		svc, err := New(deps)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = svc.Start(context.Background())
		var opErr *OpError
		if !errors.As(err, &opErr) || opErr.Op != "sweep" || !errors.Is(err, statsErr) {
			t.Fatalf("Start = %v, want a sweep OpError wrapping the stats failure", err)
		}
		if svc.Active() {
			t.Fatal("a failed sweep must not leave the service active")
		}
		if left := ovsClient.flowsUnder(CookieLoadBalancer); len(left) != 0 {
			t.Errorf("rollback left %d LB flows on the bridge", len(left))
		}
	})
}

// TestStartSweepsAPreviousProcessFlows is #557: a load balancer process
// that dies without a Stop leaves its flows on the bridge, and the next
// process's Start must remove the ones its configuration no longer has
// (a VIP deleted meanwhile) while re-stamping the ones it keeps, and
// leave another service's flows alone.
func TestStartSweepsAPreviousProcessFlows(t *testing.T) {
	perFamily(t, testStartSweepsAPreviousProcessFlows)
}

func testStartSweepsAPreviousProcessFlows(t *testing.T, f family) {
	deps, controller, ovsClient, _ := testDeps(f.vip(), f.secondVIP())
	previous, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := previous.Start(context.Background()); err != nil {
		t.Fatalf("previous Start: %v", err)
	}
	firewall := &ovs.Flow{Table: 20, Priority: 100, Match: "ip", Actions: "drop", Cookie: "0xf1be000100000001"}
	ovsClient.seed(firewall)
	previousCookie := cookieOf(ovsClient.flowsUnder(CookieLoadBalancer)[0].Cookie)

	// The previous process dies: no Stop. The next one runs without the
	// second VIP, on the same bridge and group table.
	next := deps
	next.Allocator = ct.NewZoneAllocator(nil)
	next.Config.VIPs = []VIP{f.vip()}
	svc, err := New(next)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	controller.mu.Lock()
	installedBefore := len(controller.batches)
	controller.mu.Unlock()
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		if err := svc.Stop(context.Background()); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})

	controller.mu.Lock()
	var installed int
	for _, batch := range controller.batches[installedBefore:] {
		installed += len(batch)
	}
	controller.mu.Unlock()

	flows := ovsClient.flowsUnder(CookieLoadBalancer)
	if len(flows) != installed {
		t.Errorf("LB flows on the bridge = %d, want the %d the new Start installed", len(flows), installed)
	}
	current := cookieOf(flows[0].Cookie)
	if current == previousCookie {
		t.Fatal("the new process must stamp a new generation")
	}
	for _, flow := range flows {
		if cookieOf(flow.Cookie) != current {
			t.Errorf("flow %+v kept a previous generation", flow)
		}
		if strings.Contains(flow.Match, f.addr("198.19.100.11").String()) || strings.Contains(flow.Actions, f.addr("198.19.100.11").String()) {
			t.Errorf("the removed VIP's flow %+v survived the restart", flow)
		}
	}
	if others := ovsClient.flowsUnder(0xF1BE000100000000); len(others) != 1 || others[0] != firewall {
		t.Errorf("another owner's flows = %+v, want the firewall flow untouched", others)
	}
	ovsClient.mu.Lock()
	cookieDeletes := append([]uint64(nil), ovsClient.cookieDeletes...)
	ovsClient.mu.Unlock()
	if len(cookieDeletes) != 1 || cookieDeletes[0] != previousCookie {
		t.Errorf("cookie deletes = %x, want exactly the previous generation", cookieDeletes)
	}
}

func TestStartRecoversExistingGroupsAndPrunesStale(t *testing.T) {
	perFamily(t, testStartRecoversExistingGroupsAndPrunesStale)
}

func testStartRecoversExistingGroupsAndPrunesStale(t *testing.T, f family) {
	deps, _, _, groups := testDeps(f.vip())

	// Compute the deterministic ID the VIP will claim so the fake can
	// pre-populate it (simulating a daemon restart) plus one stale group.
	probe, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	claimedID, err := probe.groupIDFor(f.vip().key())
	if err != nil {
		t.Fatalf("groupIDFor: %v", err)
	}
	staleID := GroupIDBase | 0xBEEF
	if staleID == claimedID {
		staleID = GroupIDBase | 0xBEE0
	}
	foreignID := uint32(7) // outside the LB range: must never be touched
	groups.descs = []openflow.GroupDesc{
		{GroupID: claimedID}, {GroupID: staleID}, {GroupID: foreignID},
	}
	groups.groups[claimedID] = openflow.NewGroupMod(openflow.OFPGCAdd, openflow.OFPGTSelect, claimedID)
	groups.groups[staleID] = openflow.NewGroupMod(openflow.OFPGCAdd, openflow.OFPGTSelect, staleID)
	groups.groups[foreignID] = openflow.NewGroupMod(openflow.OFPGCAdd, openflow.OFPGTAll, foreignID)

	startService(t, deps)

	groups.mu.Lock()
	defer groups.mu.Unlock()
	if groups.additions != 0 {
		t.Errorf("additions = %d, want 0 (existing group must be modified)", groups.additions)
	}
	if groups.modifies == 0 {
		t.Error("existing group was not modified")
	}
	if len(groups.deleted) != 1 || groups.deleted[0] != staleID {
		t.Errorf("deleted = %v, want [0x%x]", groups.deleted, staleID)
	}
	if _, ok := groups.groups[foreignID]; !ok {
		t.Error("foreign group outside LB range was deleted")
	}
}

func TestStopTearsDownPipeline(t *testing.T) { perFamily(t, testStopTearsDownPipeline) }

func testStopTearsDownPipeline(t *testing.T, f family) {
	deps, _, ovsClient, groups := testDeps(f.vip())
	svc := startService(t, deps)

	status, err := svc.GetVIP(ProtocolTCP, f.addrPort("198.19.100.10:443"))
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}

	if err := svc.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	ovsClient.mu.Lock()
	if len(ovsClient.strictDeletes) != 1 || ovsClient.strictDeletes[0].Table != 10 {
		t.Errorf("strict deletes = %+v, want single table 10 gate delete", ovsClient.strictDeletes)
	}
	if len(ovsClient.cookieDeletes) != 1 || ovsClient.cookieDeletes[0] != CookieLoadBalancer {
		t.Errorf("cookie deletes = %v", ovsClient.cookieDeletes)
	}
	ovsClient.mu.Unlock()

	if got := groups.bucketCount(status.GroupID); got != -1 {
		t.Errorf("group 0x%x still installed after Stop", status.GroupID)
	}
	if svc.Active() {
		t.Error("service still active after Stop")
	}
}

func TestStopErrors(t *testing.T) {
	t.Run("not started", func(t *testing.T) {
		deps, _, _, _ := testDeps()
		svc, err := New(deps)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := svc.Stop(context.Background()); !errors.Is(err, ErrNotStarted) {
			t.Fatalf("Stop = %v, want ErrNotStarted", err)
		}
	})

	t.Run("gate delete failure", func(t *testing.T) {
		deps, _, ovsClient, _ := testDeps()
		svc := startService(t, deps)
		ovsClient.strictErr = errors.New("of down")
		var opErr *OpError
		if err := svc.Stop(context.Background()); !errors.As(err, &opErr) || opErr.Op != "delete" {
			t.Fatalf("Stop = %v, want delete OpError", err)
		}
		ovsClient.strictErr = nil
	})
}

func TestAddAndRemoveVIP(t *testing.T) { perFamily(t, testAddAndRemoveVIP) }

func testAddAndRemoveVIP(t *testing.T, f family) {
	deps, _, ovsClient, groups := testDeps()
	svc := startService(t, deps)

	vip := f.vip()
	if err := svc.AddVIP(context.Background(), vip); err != nil {
		t.Fatalf("AddVIP: %v", err)
	}
	if err := svc.AddVIP(context.Background(), vip); !errors.Is(err, ErrVIPExists) {
		t.Fatalf("duplicate AddVIP = %v, want ErrVIPExists", err)
	}

	vips, err := svc.ListVIPs(), error(nil)
	if err != nil || len(vips) != 1 {
		t.Fatalf("ListVIPs = %v (%v)", vips, err)
	}
	if vips[0].VIP.Algorithm != AlgorithmHash {
		t.Errorf("effective algorithm = %q", vips[0].VIP.Algorithm)
	}

	addr := f.addrPort("198.19.100.10:443")
	if err := svc.RemoveVIP(context.Background(), ProtocolTCP, addr); err != nil {
		t.Fatalf("RemoveVIP: %v", err)
	}
	if err := svc.RemoveVIP(context.Background(), ProtocolTCP, addr); !errors.Is(err, ErrVIPNotFound) {
		t.Fatalf("second RemoveVIP = %v, want ErrVIPNotFound", err)
	}

	// Removal strict-deletes every VIP flow — the divert and dispatch, both
	// reply flows of each of the two backends and, for IPv4, the ICMP error
	// drop — and the group.
	want := 7
	if f.v6 {
		want = 6
	}
	ovsClient.mu.Lock()
	strictCount := len(ovsClient.strictDeletes)
	ovsClient.mu.Unlock()
	if strictCount != want {
		t.Errorf("strict deletes = %d, want %d", strictCount, want)
	}
	groups.mu.Lock()
	deletions := len(groups.deleted)
	groups.mu.Unlock()
	if deletions != 1 {
		t.Errorf("group deletions = %d, want 1", deletions)
	}

	if len(svc.ListVIPs()) != 0 {
		t.Error("VIP list not empty after removal")
	}
}

func TestAddVIPValidation(t *testing.T) { perFamily(t, testAddVIPValidation) }

func testAddVIPValidation(t *testing.T, f family) {
	deps, _, _, _ := testDeps()
	svc := startService(t, deps)

	bad := f.vip()
	bad.Protocol = "sctp"
	if err := svc.AddVIP(context.Background(), bad); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("AddVIP = %v, want ErrInvalidProtocol", err)
	}

	leastConn := f.vip()
	leastConn.Algorithm = "least-conn"
	if err := svc.AddVIP(context.Background(), leastConn); !errors.Is(err, ErrAlgorithmUnsupported) {
		t.Fatalf("AddVIP = %v, want ErrAlgorithmUnsupported", err)
	}

	tooMany := f.vip()
	for i := 0; i < 20; i++ {
		tooMany.Backends = append(tooMany.Backends, Backend{
			Address: f.addr(fmt.Sprintf("198.18.3.%d", i+1)), Port: 80,
		})
	}
	if err := svc.AddVIP(context.Background(), tooMany); !errors.Is(err, ErrTooManyBackends) {
		t.Fatalf("AddVIP = %v, want ErrTooManyBackends", err)
	}
}

func TestVIPOperationsRequireStart(t *testing.T) { perFamily(t, testVIPOperationsRequireStart) }

func testVIPOperationsRequireStart(t *testing.T, f family) {
	deps, _, _, _ := testDeps()
	svc, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	addr := f.addrPort("198.19.100.10:443")

	if err := svc.AddVIP(ctx, f.vip()); !errors.Is(err, ErrNotStarted) {
		t.Errorf("AddVIP = %v", err)
	}
	if err := svc.RemoveVIP(ctx, ProtocolTCP, addr); !errors.Is(err, ErrNotStarted) {
		t.Errorf("RemoveVIP = %v", err)
	}
	if err := svc.SetBackends(ctx, ProtocolTCP, addr, f.vip().Backends); !errors.Is(err, ErrNotStarted) {
		t.Errorf("SetBackends = %v", err)
	}
	if err := svc.SetBackendHealth(ctx, ProtocolTCP, addr, f.addrPort("198.18.1.5:8443"), false); !errors.Is(err, ErrNotStarted) {
		t.Errorf("SetBackendHealth = %v", err)
	}
	if err := svc.Reconcile(ctx); !errors.Is(err, ErrNotStarted) {
		t.Errorf("Reconcile = %v", err)
	}
}

func TestSetBackendHealthRebuildsGroup(t *testing.T) { perFamily(t, testSetBackendHealthRebuildsGroup) }

func testSetBackendHealthRebuildsGroup(t *testing.T, f family) {
	deps, _, _, groups := testDeps(f.vip())
	svc := startService(t, deps)

	addr := f.addrPort("198.19.100.10:443")
	status, err := svc.GetVIP(ProtocolTCP, addr)
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}
	ctx := context.Background()

	// Demote one backend: one bucket remains.
	b1 := f.addrPort("198.18.1.5:8443")
	if err := svc.SetBackendHealth(ctx, ProtocolTCP, addr, b1, false); err != nil {
		t.Fatalf("SetBackendHealth: %v", err)
	}
	if got := groups.bucketCount(status.GroupID); got != 1 {
		t.Errorf("bucket count = %d, want 1", got)
	}

	// Demote the second: zero buckets — fail closed for new connections.
	b2 := f.addrPort("198.18.1.6:8443")
	if err := svc.SetBackendHealth(ctx, ProtocolTCP, addr, b2, false); err != nil {
		t.Fatalf("SetBackendHealth: %v", err)
	}
	if got := groups.bucketCount(status.GroupID); got != 0 {
		t.Errorf("bucket count = %d, want 0 (fail closed)", got)
	}

	// The zero-bucket group mod must encode.
	groups.mu.Lock()
	empty := groups.groups[status.GroupID]
	groups.mu.Unlock()
	data, err := empty.MarshalBinary()
	if err != nil {
		t.Fatalf("zero-bucket MarshalBinary: %v", err)
	}
	if len(data) != 16 {
		t.Errorf("zero-bucket group mod length = %d, want 16 (header+body only)", len(data))
	}

	// Promote back: buckets restored.
	if err := svc.SetBackendHealth(ctx, ProtocolTCP, addr, b1, true); err != nil {
		t.Fatalf("SetBackendHealth: %v", err)
	}
	if got := groups.bucketCount(status.GroupID); got != 1 {
		t.Errorf("bucket count after promote = %d, want 1", got)
	}

	// Idempotent transition performs no group mod.
	groups.mu.Lock()
	before := groups.modifies
	groups.mu.Unlock()
	if err := svc.SetBackendHealth(ctx, ProtocolTCP, addr, b1, true); err != nil {
		t.Fatalf("SetBackendHealth idempotent: %v", err)
	}
	groups.mu.Lock()
	after := groups.modifies
	groups.mu.Unlock()
	if after != before {
		t.Errorf("idempotent health set programmed the group (%d -> %d)", before, after)
	}
}

func TestSetBackendHealthErrors(t *testing.T) { perFamily(t, testSetBackendHealthErrors) }

func testSetBackendHealthErrors(t *testing.T, f family) {
	deps, _, _, groups := testDeps(f.vip())
	svc := startService(t, deps)

	ctx := context.Background()
	addr := f.addrPort("198.19.100.10:443")

	if err := svc.SetBackendHealth(ctx, ProtocolTCP, f.addrPort("198.19.9.9:1"), f.addrPort("198.18.1.5:8443"), false); !errors.Is(err, ErrVIPNotFound) {
		t.Errorf("unknown VIP = %v, want ErrVIPNotFound", err)
	}
	if err := svc.SetBackendHealth(ctx, ProtocolTCP, addr, f.addrPort("198.19.9.9:1"), false); !errors.Is(err, ErrBackendNotFound) {
		t.Errorf("unknown backend = %v, want ErrBackendNotFound", err)
	}

	// Group modify failure rolls the health flip back.
	groups.modErr = errors.New("of down")
	b1 := f.addrPort("198.18.1.5:8443")
	var opErr *OpError
	if err := svc.SetBackendHealth(ctx, ProtocolTCP, addr, b1, false); !errors.As(err, &opErr) || opErr.Op != "group-modify" {
		t.Fatalf("SetBackendHealth = %v, want group-modify OpError", err)
	}
	groups.modErr = nil
	status, err := svc.GetVIP(ProtocolTCP, addr)
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}
	for _, b := range status.Backends {
		if !b.Healthy {
			t.Errorf("backend %v unhealthy after rolled-back transition", b.Backend)
		}
	}
}

func TestSetBackends(t *testing.T) { perFamily(t, testSetBackends) }

func testSetBackends(t *testing.T, f family) {
	deps, _, _, groups := testDeps(f.vip())
	svc := startService(t, deps)

	ctx := context.Background()
	addr := f.addrPort("198.19.100.10:443")

	// Mark an existing backend unhealthy so we can verify health survives
	// the backend-set replacement.
	b1 := f.addrPort("198.18.1.5:8443")
	if err := svc.SetBackendHealth(ctx, ProtocolTCP, addr, b1, false); err != nil {
		t.Fatalf("SetBackendHealth: %v", err)
	}

	replacement := []Backend{
		{Address: f.addr("198.18.1.5"), Port: 8443},
		{Address: f.addr("198.18.1.7"), Port: 9000, Weight: 3},
	}
	if err := svc.SetBackends(ctx, ProtocolTCP, addr, replacement); err != nil {
		t.Fatalf("SetBackends: %v", err)
	}

	status, err := svc.GetVIP(ProtocolTCP, addr)
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}
	if len(status.Backends) != 2 {
		t.Fatalf("backends = %d, want 2", len(status.Backends))
	}
	for _, b := range status.Backends {
		switch b.Backend.addrPort() {
		case b1:
			if b.Healthy {
				t.Error("retained backend lost its unhealthy state")
			}
		default:
			if !b.Healthy {
				t.Error("new backend must start healthy")
			}
		}
	}
	// Only the healthy new backend contributes a bucket.
	if got := groups.bucketCount(status.GroupID); got != 1 {
		t.Errorf("bucket count = %d, want 1", got)
	}

	// Validation errors surface.
	if err := svc.SetBackends(ctx, ProtocolTCP, addr, nil); !errors.Is(err, ErrNoBackends) {
		t.Errorf("SetBackends(nil) = %v, want ErrNoBackends", err)
	}
	if err := svc.SetBackends(ctx, ProtocolTCP, f.addrPort("198.19.9.9:1"), replacement); !errors.Is(err, ErrVIPNotFound) {
		t.Errorf("SetBackends unknown VIP = %v, want ErrVIPNotFound", err)
	}

	// Group failures roll the replacement back.
	groups.modErr = errors.New("of down")
	var opErr *OpError
	if err := svc.SetBackends(ctx, ProtocolTCP, addr, f.vip().Backends); !errors.As(err, &opErr) || opErr.Op != "group-modify" {
		t.Fatalf("SetBackends = %v, want group-modify OpError", err)
	}
	groups.modErr = nil
	status, err = svc.GetVIP(ProtocolTCP, addr)
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}
	if len(status.Backends) != 2 || status.Backends[1].Backend.Port != 9000 {
		t.Errorf("backend set changed after rolled-back SetBackends: %+v", status.Backends)
	}
}

func TestReconcileReinstallsFlowsAndGroups(t *testing.T) {
	perFamily(t, testReconcileReinstallsFlowsAndGroups)
}

func testReconcileReinstallsFlowsAndGroups(t *testing.T, f family) {
	deps, controller, _, groups := testDeps(f.vip())
	svc := startService(t, deps)

	controller.mu.Lock()
	controller.batches = nil
	controller.mu.Unlock()
	groups.mu.Lock()
	groups.modifies = 0
	groups.mu.Unlock()

	if err := svc.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	rules := controller.allRules()
	if len(rules) == 0 {
		t.Fatal("Reconcile installed no flows")
	}
	groups.mu.Lock()
	modifies := groups.modifies
	groups.mu.Unlock()
	if modifies != 1 {
		t.Errorf("group modifies = %d, want 1", modifies)
	}

	controller.installErr = errors.New("switch rejected")
	var opErr *OpError
	if err := svc.Reconcile(context.Background()); !errors.As(err, &opErr) || opErr.Op != "reconcile" {
		t.Fatalf("Reconcile = %v, want reconcile OpError", err)
	}
}

func TestHealthSnapshot(t *testing.T) { perFamily(t, testHealthSnapshot) }

func testHealthSnapshot(t *testing.T, f family) {
	deps, _, _, _ := testDeps(f.vip())
	svc := startService(t, deps)

	h := svc.Health()
	if !h.Active || h.VIPCount != 1 || h.TotalBackends != 2 || h.HealthyBackends != 2 {
		t.Errorf("Health = %+v", h)
	}

	addr := f.addrPort("198.19.100.10:443")
	if err := svc.SetBackendHealth(context.Background(), ProtocolTCP, addr, f.addrPort("198.18.1.5:8443"), false); err != nil {
		t.Fatalf("SetBackendHealth: %v", err)
	}
	h = svc.Health()
	if h.HealthyBackends != 1 {
		t.Errorf("HealthyBackends = %d, want 1", h.HealthyBackends)
	}
	if h.LastReconcile.IsZero() {
		t.Error("LastReconcile is zero")
	}
}

func TestGroupIDDeterminismAndCollisionProbing(t *testing.T) {
	perFamily(t, testGroupIDDeterminismAndCollisionProbing)
}

func testGroupIDDeterminismAndCollisionProbing(t *testing.T, f family) {
	deps, _, _, _ := testDeps()
	svc, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	key := f.vip().key()
	id1, err := svc.groupIDFor(key)
	if err != nil {
		t.Fatalf("groupIDFor: %v", err)
	}
	id2, err := svc.groupIDFor(key)
	if err != nil {
		t.Fatalf("groupIDFor: %v", err)
	}
	if id1 != id2 {
		t.Errorf("group ID not deterministic: 0x%x vs 0x%x", id1, id2)
	}

	// Occupy the deterministic slot with another VIP: probing yields the
	// next free ID.
	svc.vips[vipKey{proto: "tcp", addr: f.addr("198.18.0.99"), port: 1}] = &vipState{groupID: id1}
	id3, err := svc.groupIDFor(key)
	if err != nil {
		t.Fatalf("groupIDFor: %v", err)
	}
	if id3 == id1 {
		t.Error("collision probing did not advance")
	}
	if id3&GroupIDMask != GroupIDBase {
		t.Errorf("probed ID 0x%x escaped the LB range", id3)
	}
}

// TestBucketActionEncoding is the golden proof of the bucket action bytes.
// The encoded ct(commit,zone=42,nat(dst=198.18.1.5:8080),table=30) action was
// verified against Open vSwitch 3.3.4:
//
//	$ echo <hex> | ovs-ofctl parse-actions OpenFlow13
//	actions=ct(commit,table=30,zone=42,nat(dst=198.18.1.5:8080))
//
// Layout (struct nx_action_conntrack, 48 bytes total):
//
//	ffff 0030 00002320 0023   experimenter header, len 48, Nicira, NXAST_CT
//	0001                      flags = NX_CT_F_COMMIT
//	00000000                  zone_src = 0 (immediate zone)
//	002a                      zone_imm = 42
//	1e                        recirc_table = 30
//	000000                    pad
//	0000                      alg = 0
//	ffff 0018 00002320 0024   nested NXAST_NAT header, len 24
//	0000                      pad
//	0002                      flags = NX_NAT_F_DST
//	0011                      range_present = IPv4_MIN | PROTO_MIN
//	c6120105                  198.18.1.5
//	1f90                      port 8080
//	0000                      pad to 8
func TestBucketActionEncoding(t *testing.T) { perFamily(t, testBucketActionEncoding) }

func testBucketActionEncoding(t *testing.T, f family) {
	svc, err := New(func() Deps { d, _, _, _ := testDeps(); return d }())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	state := &vipState{
		vip: VIP{
			Address:  f.addr("198.19.100.10"),
			Port:     443,
			Protocol: ProtocolTCP,
			Backends: []Backend{{Address: f.addr("198.18.1.5"), Port: 8080}},
		},
		groupID: GroupIDBase,
		healthy: map[netip.AddrPort]bool{f.addrPort("198.18.1.5:8080"): true},
	}

	svc.connectionZone = 42
	mod := svc.groupMod(state)
	if mod.Type != openflow.OFPGTSelect {
		t.Errorf("group type = %d, want OFPGT_SELECT", mod.Type)
	}
	if len(mod.Buckets) != 1 {
		t.Fatalf("buckets = %d, want 1", len(mod.Buckets))
	}
	if mod.Buckets[0].Weight != 1 {
		t.Errorf("default weight = %d, want 1", mod.Buckets[0].Weight)
	}
	if len(mod.Buckets[0].Actions) != 1 {
		t.Fatalf("bucket actions = %d, want 1", len(mod.Buckets[0].Actions))
	}

	data, err := mod.Buckets[0].Actions[0].MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	// ct(commit,zone=42,nat(dst=198.18.1.5:8080),table=28): the bucket
	// recirculates into the hairpin stage, not straight to table 30.
	golden := "ffff0030000023200023000100000000002a1c0000000000" +
		"ffff0018000023200024000000020011c61201051f900000"
	if f.v6 {
		// ct(commit,zone=42,nat(dst=[2001:db8:18:1::5]:8080),table=28): 64
		// bytes, whose NAT action is 40 long and has range_present =
		// IPv6_MIN | PROTO_MIN, 16 address bytes, the port and 6 of padding.
		golden = "ffff0040000023200023000100000000002a1c0000000000" +
			"ffff002800002320002400000002001420010db80018000100000000000000051f90000000000000"
	}
	if got := hex.EncodeToString(data); got != golden {
		t.Errorf("bucket action bytes:\n got  %s\n want %s", got, golden)
	}
}

// TestIPv4PipelineIsPinned holds the flows, the zone key and the group ID of
// an IPv4 VIP to the values a running gateway has on its bridge.
func TestIPv4PipelineIsPinned(t *testing.T) {
	deps, controller, _, _ := testDeps(testVIP())
	deps.Config.HairpinPrefixes = []netip.Prefix{netip.MustParsePrefix("198.18.1.0/24")}
	svc := startService(t, deps)
	status, err := svc.GetVIP(ProtocolTCP, netip.MustParseAddrPort("198.19.100.10:443"))
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}
	if got, want := status.GroupID, uint32(0x4c420011); got != want {
		t.Errorf("group ID = 0x%x, want 0x%x", got, want)
	}
	if got, want := testVIP().key().String(), "tcp/198.19.100.10:443"; got != want {
		t.Errorf("zone key = %q, want %q", got, want)
	}
	var got []string
	for _, r := range controller.allRules() {
		got = append(got, fmt.Sprintf("table=%d,priority=%d,%s actions=%s", r.Table, r.Priority, r.Match, r.Actions))
	}
	want := []string{
		"table=20,priority=250,dl_type=0x0800,nw_proto=6,nw_dst=198.19.100.10,tp_dst=443 actions=load:0x11->NXM_NX_REG1[16..31],ct(table=26,zone=38478,nat)",
		"table=26,priority=200,ct_state=+new+trk,dl_type=0x0800,nw_proto=6,nw_dst=198.19.100.10,tp_dst=443 actions=group:1279393809",
		"table=28,priority=200,ct_state=+new+trk,reg1=0x110000/0xffff0000,dl_type=0x0800,nw_src=198.18.1.0/24 actions=ct(commit,zone=46007,nat(src=198.19.100.10),table=30)",
		"table=28,priority=200,ct_state=+est+trk,reg1=0x110000/0xffff0000,dl_type=0x0800,nw_src=198.18.1.0/24 actions=ct(zone=46007,nat,table=30)",
		"table=20,priority=260,reg1=0/0x1,dl_type=0x0800,nw_proto=6,nw_src=198.18.1.5,tp_src=8443 actions=load:1->NXM_NX_REG1[0],ct(table=29,zone=46007,nat)",
		"table=29,priority=200,ct_zone=46007,dl_type=0x0800,nw_proto=6,nw_src=198.18.1.5,tp_src=8443 actions=ct(table=29,zone=38478,nat)",
		"table=20,priority=260,reg1=0/0x1,dl_type=0x0800,nw_proto=6,nw_src=198.18.1.6,tp_src=8443 actions=load:1->NXM_NX_REG1[0],ct(table=29,zone=46007,nat)",
		"table=29,priority=200,ct_zone=46007,dl_type=0x0800,nw_proto=6,nw_src=198.18.1.6,tp_src=8443 actions=ct(table=29,zone=38478,nat)",
		"table=29,priority=90,ct_zone=38478,dl_type=0x0800,nw_proto=1,nw_dst=198.19.100.10 actions=drop",
		"table=26,priority=400,ct_state=+inv+trk actions=drop",
		"table=26,priority=300,ct_state=+est+trk actions=goto_table:28",
		"table=26,priority=300,ct_state=+rel+trk actions=goto_table:28",
		"table=26,priority=0, actions=drop",
		"table=28,priority=0, actions=goto_table:30",
		"table=29,priority=100,ct_state=+est+rpl+trk actions=goto_table:30",
		"table=29,priority=0, actions=resubmit(,20)",
		"table=20,priority=240,reg1=0/0x1,dl_type=0x0800,nw_proto=1,icmp_type=3 actions=load:1->NXM_NX_REG1[0],ct(commit,table=29,zone=46007,nat)",
		"table=29,priority=210,ct_zone=46007,dl_type=0x0800,nw_proto=1,icmp_type=3 actions=ct(commit,table=29,zone=38478,nat)",
		"table=29,priority=110,ct_zone=38478,ct_state=+rel-rpl+trk,dl_type=0x0800,nw_proto=1,icmp_type=3 actions=ct(commit,table=30,zone=46007,nat)",
		"table=20,priority=240,reg1=0/0x1,dl_type=0x0800,nw_proto=1,icmp_type=11 actions=load:1->NXM_NX_REG1[0],ct(commit,table=29,zone=46007,nat)",
		"table=29,priority=210,ct_zone=46007,dl_type=0x0800,nw_proto=1,icmp_type=11 actions=ct(commit,table=29,zone=38478,nat)",
		"table=29,priority=110,ct_zone=38478,ct_state=+rel-rpl+trk,dl_type=0x0800,nw_proto=1,icmp_type=11 actions=ct(commit,table=30,zone=46007,nat)",
		"table=20,priority=240,reg1=0/0x1,dl_type=0x0800,nw_proto=1,icmp_type=12 actions=load:1->NXM_NX_REG1[0],ct(commit,table=29,zone=46007,nat)",
		"table=29,priority=210,ct_zone=46007,dl_type=0x0800,nw_proto=1,icmp_type=12 actions=ct(commit,table=29,zone=38478,nat)",
		"table=29,priority=110,ct_zone=38478,ct_state=+rel-rpl+trk,dl_type=0x0800,nw_proto=1,icmp_type=12 actions=ct(commit,table=30,zone=46007,nat)",
		"table=29,priority=110,ct_zone=38478,ct_state=+rel+rpl+trk,dl_type=0x0800,nw_proto=1 actions=goto_table:30",
		"table=10,priority=3, actions=goto_table:20",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("flows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// rulesIn returns the rules in table at priority.
func rulesIn(rules []zoneflows.FlowRule, table, priority int) []zoneflows.FlowRule {
	var out []zoneflows.FlowRule
	for _, r := range rules {
		if r.Table == table && r.Priority == priority {
			out = append(out, r)
		}
	}
	return out
}

// assertReplyPath checks the #718 half of a VIP's pipeline. Without the
// reply divert a backend's reply never meets the VIP's conntrack zone and
// reaches the client from the backend's address, which the client drops.
func assertReplyPath(t *testing.T, f family, svc *Service, rules []zoneflows.FlowRule, vip VIP) {
	t.Helper()
	status, err := svc.GetVIP(vip.Protocol, netip.AddrPortFrom(vip.Address, vip.Port))
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}
	if svc.hairpinZone == 0 || svc.hairpinZone == status.CTZone {
		t.Fatalf("hairpin zone %d must be allocated and distinct from the VIP zone %d", svc.hairpinZone, status.CTZone)
	}

	diverts := rulesIn(rules, int(modes.TableCTGate), prioLBReplyDivert)
	undnat := rulesIn(rules, int(modes.TableLBReply), prioLBReplyUnDNAT)
	if prioLBReplyUnDNAT <= prioLBReplyEst {
		t.Error("the per-backend un-DNAT must be tried before the reply verdict")
	}
	if len(diverts) != len(vip.Backends) || len(undnat) != len(vip.Backends) {
		t.Fatalf("reply flows = %d diverts, %d un-DNAT; want one each per backend (%d)",
			len(diverts), len(undnat), len(vip.Backends))
	}
	for i, b := range vip.Backends {
		source := fmt.Sprintf("dl_type=%s,nw_proto=6,%s=%s,tp_src=%d", f.ethType, f.src, b.Address, b.Port)
		if want := "reg1=0/0x1," + source; diverts[i].Match != want {
			t.Errorf("reply divert match = %q, want %q", diverts[i].Match, want)
		}
		if want := fmt.Sprintf("load:1->NXM_NX_REG1[0],ct(table=29,zone=%d,nat)", svc.hairpinZone); diverts[i].Actions != want {
			t.Errorf("reply divert actions = %q, want %q (hairpin zone first)", diverts[i].Actions, want)
		}
		if want := fmt.Sprintf("ct_zone=%d,%s", svc.hairpinZone, source); undnat[i].Match != want {
			t.Errorf("un-DNAT match = %q, want %q (only a packet back from the hairpin zone)", undnat[i].Match, want)
		}
		if want := fmt.Sprintf("ct(table=29,zone=%d,nat)", status.CTZone); undnat[i].Actions != want {
			t.Errorf("un-DNAT actions = %q, want %q (the connection zone)", undnat[i].Actions, want)
		}
	}

	for _, check := range []struct {
		table, priority int
		match, actions  string
		purpose         string
	}{
		{26, prioLBEstRel, "ct_state=+est+trk", "goto_table:28", "established requests pass the hairpin stage"},
		{28, prioLBMissHairpin, "", "goto_table:30", "non-hairpin connections continue"},
		{29, prioLBReplyEst, "ct_state=+est+rpl+trk", "goto_table:30", "a VIP reply continues un-NATed"},
		{29, prioLBReplyMiss, "", "resubmit(,20)", "a backend's own traffic returns to the gate"},
	} {
		got := rulesIn(rules, check.table, check.priority)
		found := false
		for _, r := range got {
			if r.Match == check.match && r.Actions == check.actions {
				found = true
			}
		}
		if !found {
			t.Errorf("table %d priority %d: no %q -> %q (%s); have %+v",
				check.table, check.priority, check.match, check.actions, check.purpose, got)
		}
	}
}

// TestHairpinPrefixesSourceNATToTheVIP pins the hairpin half of #718: a
// connection from a hairpin prefix is source-NATed to the VIP in the shared
// hairpin zone, committed on its first packet and applied to the rest.
func TestHairpinPrefixesSourceNATToTheVIP(t *testing.T) {
	perFamily(t, testHairpinPrefixesSourceNATToTheVIP)
}

func testHairpinPrefixesSourceNATToTheVIP(t *testing.T, f family) {
	deps, controller, _, _ := testDeps(f.vip())
	deps.Config.HairpinPrefixes = []netip.Prefix{
		f.prefix("198.18.1.0/24"),
		f.prefix("203.0.113.9/24"), // installed masked
	}
	svc := startService(t, deps)
	status, err := svc.GetVIP(ProtocolTCP, f.addrPort("198.19.100.10:443"))
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}

	hairpin := rulesIn(controller.allRules(), int(modes.TableLBHairpin), prioLBHairpin)
	if len(hairpin) != 4 {
		t.Fatalf("hairpin flows = %d, want a commit and an established flow per prefix", len(hairpin))
	}
	for i, src := range []netip.Prefix{f.prefix("198.18.1.0/24"), f.prefix("203.0.113.0/24")} {
		source := fmt.Sprintf("reg1=0x%x/0xffff0000,dl_type=%s,%s=%s", status.GroupID<<16, f.ethType, f.src, src)
		commit, est := hairpin[2*i], hairpin[2*i+1]
		if commit.Match != "ct_state=+new+trk,"+source {
			t.Errorf("hairpin commit match = %q", commit.Match)
		}
		if want := fmt.Sprintf("ct(commit,zone=%d,nat(src=%s),table=30)", svc.hairpinZone, f.natText("198.19.100.10")); commit.Actions != want {
			t.Errorf("hairpin commit actions = %q, want %q", commit.Actions, want)
		}
		if est.Match != "ct_state=+est+trk,"+source {
			t.Errorf("hairpin established match = %q", est.Match)
		}
		if want := fmt.Sprintf("ct(zone=%d,nat,table=30)", svc.hairpinZone); est.Actions != want {
			t.Errorf("hairpin established actions = %q, want %q", est.Actions, want)
		}
	}
}

// TestHairpinPrefixes_OnlyTheVIPsFamily: the prefixes of both versions stand
// in one list, and a VIP gets the source NAT flows of its own version's.
func TestHairpinPrefixes_OnlyTheVIPsFamily(t *testing.T) {
	deps, controller, _, _ := testDeps(ipv4.vip(), ipv6.vip())
	deps.Config.HairpinPrefixes = []netip.Prefix{ipv6.prefix("198.18.1.0/24"), ipv4.prefix("198.18.1.0/24")}
	svc := startService(t, deps)
	hairpin := rulesIn(controller.allRules(), int(modes.TableLBHairpin), prioLBHairpin)
	if len(hairpin) != 4 {
		t.Fatalf("hairpin flows = %+v, want a commit and an established flow per VIP", hairpin)
	}
	for _, f := range []family{ipv4, ipv6} {
		status, err := svc.GetVIP(ProtocolTCP, f.addrPort("198.19.100.10:443"))
		if err != nil {
			t.Fatalf("GetVIP: %v", err)
		}
		source := fmt.Sprintf("reg1=0x%x/0xffff0000,dl_type=%s,%s=%s", status.GroupID<<16, f.ethType, f.src, f.prefix("198.18.1.0/24"))
		var states []string
		for _, r := range hairpin {
			if state, ok := strings.CutSuffix(r.Match, source); ok {
				states = append(states, state)
			}
		}
		if got := strings.Join(states, " "); got != "ct_state=+new+trk, ct_state=+est+trk," {
			t.Errorf("source NAT flows of %s = %q in %+v", status.VIP.Address, got, hairpin)
		}
	}
}

// TestBothFamiliesOfOneService: a service with both versions is two VIPs of
// one port. They share the zones and nothing else, so one goes without the
// other.
func TestBothFamiliesOfOneService(t *testing.T) {
	deps, _, ovsClient, groups := testDeps(ipv4.vip(), ipv6.vip())
	svc := startService(t, deps)
	v4, err := svc.GetVIP(ProtocolTCP, ipv4.addrPort("198.19.100.10:443"))
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}
	v6, err := svc.GetVIP(ProtocolTCP, ipv6.addrPort("198.19.100.10:443"))
	if err != nil {
		t.Fatalf("GetVIP: %v", err)
	}
	if v4.GroupID == v6.GroupID || v4.CTZone != v6.CTZone {
		t.Errorf("groups 0x%x and 0x%x, zones %d and %d; want two groups and one zone", v4.GroupID, v6.GroupID, v4.CTZone, v6.CTZone)
	}
	icmpErrors := len(svc.icmpErrorRules())
	flowsOf := func(f family) int {
		n := 0
		for _, flow := range ovsClient.flowsUnder(CookieLoadBalancer) {
			if strings.Contains(flow.Match, "dl_type="+f.ethType) {
				n++
			}
		}
		return n
	}
	// A divert, a dispatch and two reply flows for each of two backends. IPv4
	// also has the ICMP error flows of the service and the VIP's error drop.
	if a, b := flowsOf(ipv4), flowsOf(ipv6); a != 6+icmpErrors+1 || b != 6 {
		t.Errorf("flows = %d IPv4 and %d IPv6, want %d and 6", a, b, 6+icmpErrors+1)
	}

	if err := svc.RemoveVIP(context.Background(), ProtocolTCP, ipv4.addrPort("198.19.100.10:443")); err != nil {
		t.Fatalf("RemoveVIP: %v", err)
	}
	if a, b := flowsOf(ipv4), flowsOf(ipv6); a != icmpErrors || b != 6 {
		t.Errorf("flows after the IPv4 VIP went = %d IPv4 and %d IPv6, want %d and 6", a, b, icmpErrors)
	}
	if got := groups.bucketCount(v6.GroupID); got != 2 {
		t.Errorf("buckets of the IPv6 VIP = %d, want 2", got)
	}
	if got := groups.bucketCount(v4.GroupID); got != -1 {
		t.Errorf("the IPv4 VIP's group is still there with %d buckets", got)
	}
}

// TestSetBackends_OtherFamilyChangesNothing: the refusal comes before a flow
// or a group is touched.
func TestSetBackends_OtherFamilyChangesNothing(t *testing.T) {
	perFamily(t, func(t *testing.T, f family) {
		deps, controller, ovsClient, groups := testDeps(f.vip())
		svc := startService(t, deps)
		addr := f.addrPort("198.19.100.10:443")
		calls, modifies := controller.calls, groups.modifies

		mixed := append(f.vip().Backends, Backend{Address: f.other().addr("198.18.1.7"), Port: 8443})
		if err := svc.SetBackends(context.Background(), ProtocolTCP, addr, mixed); !errors.Is(err, ErrBackendFamily) {
			t.Fatalf("SetBackends = %v, want ErrBackendFamily", err)
		}
		if controller.calls != calls || groups.modifies != modifies || len(ovsClient.strictDeletes) != 0 {
			t.Errorf("a refused set programmed the switch: %d installs, %d group changes, %d deletes",
				controller.calls-calls, groups.modifies-modifies, len(ovsClient.strictDeletes))
		}
		status, err := svc.GetVIP(ProtocolTCP, addr)
		if err != nil {
			t.Fatalf("GetVIP: %v", err)
		}
		if len(status.Backends) != 2 {
			t.Errorf("backends = %+v, want the two it had", status.Backends)
		}
	})
}

func TestNoHairpinPrefixesNoSourceNAT(t *testing.T) { perFamily(t, testNoHairpinPrefixesNoSourceNAT) }

func testNoHairpinPrefixesNoSourceNAT(t *testing.T, f family) {
	deps, controller, _, _ := testDeps(f.vip())
	startService(t, deps)
	if got := rulesIn(controller.allRules(), int(modes.TableLBHairpin), prioLBHairpin); len(got) != 0 {
		t.Errorf("hairpin flows without hairpin prefixes: %+v", got)
	}
}

// TestVIPsShareOneConnectionZone pins that the connections of every VIP are
// in one conntrack zone: an ICMP error names no VIP, so the zone to look its
// connection up in has to be known without one.
func TestVIPsShareOneConnectionZone(t *testing.T) { perFamily(t, testVIPsShareOneConnectionZone) }

func testVIPsShareOneConnectionZone(t *testing.T, f family) {
	deps, controller, _, groups := testDeps(f.vip(), f.secondVIP())
	svc := startService(t, deps)
	third := f.secondVIP()
	third.Protocol = ProtocolUDP
	if err := svc.AddVIP(context.Background(), third); err != nil {
		t.Fatalf("AddVIP: %v", err)
	}

	zone, held := deps.Allocator.Lookup(AllocatorOwnerLB, connectionZoneKey)
	if !held || zone == 0 || zone == svc.hairpinZone {
		t.Fatalf("connection zone = %d (held %v), want one of its own beside the hairpin zone %d", zone, held, svc.hairpinZone)
	}
	if all := deps.Allocator.Snapshot(); len(all) != 2 {
		t.Errorf("zones held for three VIPs = %v, want the connection and the hairpin zone", all)
	}
	for _, status := range svc.ListVIPs() {
		if status.CTZone != zone {
			t.Errorf("VIP %s reports zone %d, want %d", status.VIP.Address, status.CTZone, zone)
		}
		group := groups.groups[status.GroupID]
		for i, bucket := range group.Buckets {
			got, err := bucket.Actions[0].MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			backend := status.VIP.Backends[i]
			want, err := openflow.NewActionCT(openflow.NXCTFCommit, zone, modes.TableLBHairpin,
				openflow.NewActionNATDst(backend.Address, backend.Port)).MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("group 0x%x bucket %d = %x, want a commit into zone %d (%x)", status.GroupID, i, got, zone, want)
			}
		}
	}

	rules := controller.allRules()
	diverts := rulesIn(rules, int(modes.TableCTGate), prioLBDivert)
	if len(diverts) != 3 {
		t.Fatalf("request diverts = %d, want one per VIP", len(diverts))
	}
	for _, r := range diverts {
		if !strings.HasSuffix(r.Actions, fmt.Sprintf(",ct(table=26,zone=%d,nat)", zone)) {
			t.Errorf("request divert actions = %q, want the connection zone %d", r.Actions, zone)
		}
	}
	undnat := rulesIn(rules, int(modes.TableLBReply), prioLBReplyUnDNAT)
	if len(undnat) != 4 {
		t.Fatalf("un-DNAT flows = %d, want one per backend", len(undnat))
	}
	for _, r := range undnat {
		if want := fmt.Sprintf("ct(table=29,zone=%d,nat)", zone); r.Actions != want {
			t.Errorf("un-DNAT actions = %q, want %q", r.Actions, want)
		}
	}

	// The zone outlives a VIP and goes with the service.
	if err := svc.RemoveVIP(context.Background(), ProtocolUDP, netip.AddrPortFrom(third.Address, third.Port)); err != nil {
		t.Fatalf("RemoveVIP: %v", err)
	}
	if got, held := deps.Allocator.Lookup(AllocatorOwnerLB, connectionZoneKey); !held || got != zone {
		t.Errorf("connection zone after RemoveVIP = %d (held %v), want %d", got, held, zone)
	}
	if err := svc.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if all := deps.Allocator.Snapshot(); len(all) != 0 {
		t.Errorf("zones held after Stop: %v", all)
	}
}

// TestHairpinFlowsNameTheVIPByItsMark pins what tells table 28 the VIP now
// that the zone does not: the request divert puts the low half of the VIP's
// group ID into the upper half of register 1 and leaves the reply mark, bit
// 0, alone; the hairpin flows of the VIP match that half and no other bit.
func TestHairpinFlowsNameTheVIPByItsMark(t *testing.T) {
	perFamily(t, testHairpinFlowsNameTheVIPByItsMark)
}

func testHairpinFlowsNameTheVIPByItsMark(t *testing.T, f family) {
	deps, controller, _, _ := testDeps(f.vip(), f.secondVIP())
	deps.Config.HairpinPrefixes = []netip.Prefix{f.prefix("198.18.1.0/24")}
	svc := startService(t, deps)
	rules := controller.allRules()

	marks := make(map[uint32]string)
	for _, status := range svc.ListVIPs() {
		address := status.VIP.Address.String()
		natArgument := address
		if f.v6 {
			natArgument = "[" + address + "]"
		}
		mark := status.GroupID & 0xffff
		if other, taken := marks[mark]; taken {
			t.Fatalf("VIPs %s and %s share the mark 0x%x", other, address, mark)
		}
		marks[mark] = address

		diverts := 0
		for _, r := range rulesIn(rules, int(modes.TableCTGate), prioLBDivert) {
			if !strings.Contains(r.Match, f.dst+"="+address+",") {
				continue
			}
			diverts++
			if want := fmt.Sprintf("load:0x%x->NXM_NX_REG1[16..31],ct(", mark); !strings.HasPrefix(r.Actions, want) {
				t.Errorf("request divert of %s = %q, want it to begin with %q", address, r.Actions, want)
			}
		}
		if diverts != 1 {
			t.Errorf("request diverts of %s = %d, want 1", address, diverts)
		}

		sourceNATs := 0
		for _, r := range rulesIn(rules, int(modes.TableLBHairpin), prioLBHairpin) {
			if strings.Contains(r.Match, "ct_zone") {
				t.Errorf("hairpin match %q names a zone every VIP shares", r.Match)
			}
			if !strings.Contains(r.Actions, "nat(src="+natArgument+")") {
				continue
			}
			sourceNATs++
			if want := fmt.Sprintf("ct_state=+new+trk,reg1=0x%x/0xffff0000,dl_type=%s,%s=%s", mark<<16, f.ethType, f.src, f.prefix("198.18.1.0/24")); r.Match != want {
				t.Errorf("hairpin commit match of %s = %q, want %q", address, r.Match, want)
			}
		}
		if sourceNATs != 1 {
			t.Errorf("source NAT flows of %s = %d, want 1", address, sourceNATs)
		}
	}

	// Two VIPs whose keys hash to one slot still get marks of their own.
	key := f.vip().key()
	first, err := svc.groupIDFor(key)
	if err != nil {
		t.Fatalf("groupIDFor: %v", err)
	}
	probe := &Service{vips: map[vipKey]*vipState{{proto: "tcp", port: 1}: {groupID: first}}}
	second, err := probe.groupIDFor(key)
	if err != nil {
		t.Fatalf("groupIDFor: %v", err)
	}
	if vipMark(first) == vipMark(second) {
		t.Errorf("group IDs 0x%x and 0x%x share a mark", first, second)
	}
}

// TestStart_ReleasesZonesNoVIPUses: an earlier version held a zone for each
// VIP, and the allocator restores them from the bridge. A successful Start
// gives them back and leaves other owners' zones alone; a failed one leaves
// them for the next.
func TestStart_ReleasesZonesNoVIPUses(t *testing.T) { perFamily(t, testStart_ReleasesZonesNoVIPUses) }

func testStart_ReleasesZonesNoVIPUses(t *testing.T, f family) {
	ctx := context.Background()
	deps, controller, _, _ := testDeps(f.vip())
	for _, zone := range []struct{ owner, key string }{
		{AllocatorOwnerLB, f.vip().key().String()},
		{AllocatorOwnerLB, "udp/198.19.100.99:53"},
		{AllocatorOwnerLB, hairpinZoneKey},
		{"nat", "gateway"},
		{"lbx", "tcp/198.19.100.10:443"},
	} {
		if _, err := deps.Allocator.Allocate(ctx, zone.owner, zone.key); err != nil {
			t.Fatalf("Allocate: %v", err)
		}
	}
	hairpin, _ := deps.Allocator.Lookup(AllocatorOwnerLB, hairpinZoneKey)

	svc, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	controller.installErr = errors.New("switch rejected")
	if err := svc.Start(ctx); !errors.Is(err, controller.installErr) {
		t.Fatalf("Start = %v, want the install failure", err)
	}
	controller.installErr = nil
	if _, held := deps.Allocator.Lookup(AllocatorOwnerLB, "udp/198.19.100.99:53"); !held {
		t.Error("a failed Start released a zone it did not take")
	}

	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	held := deps.Allocator.Snapshot()
	for _, name := range []string{"lb/" + hairpinZoneKey, "lb/" + connectionZoneKey, "nat/gateway", "lbx/tcp/198.19.100.10:443"} {
		if _, ok := held[name]; !ok {
			t.Errorf("zone %q is gone: %v", name, held)
		}
	}
	if len(held) != 4 {
		t.Errorf("zones held after Start = %v, want no zone of a VIP", held)
	}
	if hairpin == 0 || svc.hairpinZone == 0 {
		t.Errorf("hairpin zone = %d, before %d", svc.hairpinZone, hairpin)
	}
	if err := svc.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

// failingPersister refuses the n-th save (1-based) and accepts the others.
type failingPersister struct {
	failOn int
	saves  int
}

func (p *failingPersister) Save(context.Context, map[string]uint16) error {
	p.saves++
	if p.saves == p.failOn {
		return errPersistRefused
	}
	return nil
}

func (p *failingPersister) Load(context.Context) (map[string]uint16, error) {
	return map[string]uint16{"lb/tcp/198.19.100.99:80": 7}, nil
}

var errPersistRefused = errors.New("persist refused")

// TestStartGivesBackZonesWhenOneIsRefused fails each zone step of Start in
// turn: the two allocations, and the release of an earlier version's zone.
func TestStartGivesBackZonesWhenOneIsRefused(t *testing.T) {
	perFamily(t, testStartGivesBackZonesWhenOneIsRefused)
}

func testStartGivesBackZonesWhenOneIsRefused(t *testing.T, f family) {
	for _, tt := range []struct {
		name   string
		failOn int
		wantOp string
	}{
		{"the hairpin zone", 1, "allocate"},
		{"the connection zone", 2, "allocate"},
		{"an earlier version's zone", 3, "release"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			deps, _, ovsClient, groups := testDeps(f.vip())
			deps.Allocator = ct.NewZoneAllocator(&failingPersister{failOn: tt.failOn})
			if err := deps.Allocator.Restore(ctx); err != nil {
				t.Fatalf("Restore: %v", err)
			}
			svc, err := New(deps)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			err = svc.Start(ctx)
			var opErr *OpError
			if !errors.As(err, &opErr) || opErr.Op != tt.wantOp || !errors.Is(err, errPersistRefused) {
				t.Fatalf("Start = %v, want a %s OpError", err, tt.wantOp)
			}
			for _, key := range []string{hairpinZoneKey, connectionZoneKey} {
				if zone, held := deps.Allocator.Lookup(AllocatorOwnerLB, key); held {
					t.Errorf("zone %d of %q still held", zone, key)
				}
			}
			if left := ovsClient.flowsUnder(CookieLoadBalancer); len(left) != 0 || len(groups.groups) != 0 {
				t.Errorf("left on the switch: %d flows, %d groups", len(left), len(groups.groups))
			}
			if err := svc.Start(ctx); err != nil {
				t.Fatalf("Start once the save works: %v", err)
			}
			if err := svc.Stop(ctx); err != nil {
				t.Fatalf("Stop: %v", err)
			}
		})
	}
}

func TestHairpinZoneLifecycle(t *testing.T) { perFamily(t, testHairpinZoneLifecycle) }

func testHairpinZoneLifecycle(t *testing.T, f family) {
	deps, _, _, _ := testDeps(f.vip())
	svc := startService(t, deps)
	zone := svc.hairpinZone
	if err := svc.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	// Released: the allocator hands the same key a zone again, and the
	// service starts cleanly a second time.
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if svc.hairpinZone == 0 {
		t.Errorf("hairpin zone not re-allocated (was %d)", zone)
	}
}

// refusingPersister fails every save, so every new zone allocation fails.
type refusingPersister struct{}

func (refusingPersister) Save(context.Context, map[string]uint16) error {
	return errors.New("persist refused")
}

func (refusingPersister) Load(context.Context) (map[string]uint16, error) { return nil, nil }

func TestStartFailsWhenTheHairpinZoneCannotBeAllocated(t *testing.T) {
	perFamily(t, testStartFailsWhenTheHairpinZoneCannotBeAllocated)
}

func testStartFailsWhenTheHairpinZoneCannotBeAllocated(t *testing.T, f family) {
	deps, controller, _, groups := testDeps(f.vip())
	deps.Allocator = ct.NewZoneAllocator(refusingPersister{})
	svc, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var opErr *OpError
	if err := svc.Start(context.Background()); !errors.As(err, &opErr) || opErr.Op != "allocate" {
		t.Fatalf("Start = %v, want an allocate OpError", err)
	}
	if len(controller.allRules()) != 0 || groups.additions != 0 {
		t.Error("nothing may be programmed before the hairpin zone exists")
	}
}

// TestBackendServesOneVIPPerProtocol pins the constraint the reply divert
// imposes: a backend endpoint's replies belong to exactly one VIP.
func TestBackendServesOneVIPPerProtocol(t *testing.T) {
	perFamily(t, testBackendServesOneVIPPerProtocol)
}

func testBackendServesOneVIPPerProtocol(t *testing.T, f family) {
	deps, _, _, _ := testDeps(f.vip())
	svc := startService(t, deps)
	ctx := context.Background()

	shared := f.vip()
	shared.Address = f.addr("198.19.100.11")
	if err := svc.AddVIP(ctx, shared); !errors.Is(err, ErrBackendInUse) {
		t.Errorf("AddVIP sharing a backend = %v, want ErrBackendInUse", err)
	}

	udp := shared
	udp.Protocol = ProtocolUDP
	if err := svc.AddVIP(ctx, udp); err != nil {
		t.Errorf("the same endpoint under another protocol is a different tuple: %v", err)
	}

	other := VIP{
		Address: f.addr("198.19.100.12"), Port: 80, Protocol: ProtocolTCP,
		Backends: []Backend{{Address: f.addr("198.18.2.1"), Port: 80}},
	}
	if err := svc.AddVIP(ctx, other); err != nil {
		t.Fatalf("AddVIP: %v", err)
	}
	if err := svc.SetBackends(ctx, ProtocolTCP, netip.AddrPortFrom(other.Address, other.Port), f.vip().Backends); !errors.Is(err, ErrBackendInUse) {
		t.Errorf("SetBackends onto another VIP's backend = %v, want ErrBackendInUse", err)
	}
	// A VIP may of course keep its own backends.
	if err := svc.SetBackends(ctx, ProtocolTCP, f.addrPort("198.19.100.10:443"), f.vip().Backends); err != nil {
		t.Errorf("SetBackends to its own set: %v", err)
	}
}

// TestSetBackendsMovesTheReplyDiverts pins that the reply path follows the
// backend set: a new backend's divert is installed, a removed backend's is
// strict-deleted, and a failed group update takes the new divert back out.
func TestSetBackendsMovesTheReplyDiverts(t *testing.T) {
	perFamily(t, testSetBackendsMovesTheReplyDiverts)
}

func testSetBackendsMovesTheReplyDiverts(t *testing.T, f family) {
	deps, controller, ovsClient, groups := testDeps(f.vip())
	svc := startService(t, deps)
	ctx := context.Background()
	addr := f.addrPort("198.19.100.10:443")

	replacement := []Backend{
		{Address: f.addr("198.18.1.5"), Port: 8443},
		{Address: f.addr("198.18.1.7"), Port: 9000},
	}
	if err := svc.SetBackends(ctx, ProtocolTCP, addr, replacement); err != nil {
		t.Fatalf("SetBackends: %v", err)
	}
	last := controller.batches[len(controller.batches)-1]
	if got := rulesIn(last, int(modes.TableCTGate), prioLBReplyDivert); len(got) != 2 ||
		!strings.Contains(got[1].Match, f.src+"="+f.addr("198.18.1.7").String()+",tp_src=9000") {
		t.Errorf("installed reply diverts = %+v", got)
	}
	if len(ovsClient.strictDeletes) != 2 {
		t.Fatalf("strict deletes = %+v, want the removed backend's two reply flows", ovsClient.strictDeletes)
	}
	for _, d := range ovsClient.strictDeletes {
		if !strings.Contains(d.Match, f.src+"="+f.addr("198.18.1.6").String()+",tp_src=8443") {
			t.Errorf("deleted %+v, which is not the removed backend's", d)
		}
	}

	groups.modErr = errors.New("of down")
	before := len(ovsClient.strictDeletes)
	if err := svc.SetBackends(ctx, ProtocolTCP, addr, append(replacement, Backend{Address: f.addr("198.18.1.8"), Port: 1})); err == nil {
		t.Fatal("SetBackends must fail when the group cannot be modified")
	}
	added := ovsClient.strictDeletes[before:]
	if len(added) != 2 {
		t.Fatalf("rollback deletes = %+v, want the never-selectable backend's two reply flows", added)
	}
	for _, d := range added {
		if !strings.Contains(d.Match, f.src+"="+f.addr("198.18.1.8").String()+",tp_src=1") {
			t.Errorf("rollback deleted %+v", d)
		}
	}

	groups.modErr = nil
	ovsClient.strictErr = errors.New("delete refused")
	var opErr *OpError
	if err := svc.SetBackends(ctx, ProtocolTCP, addr, f.vip().Backends); !errors.As(err, &opErr) || opErr.Op != "delete" {
		t.Errorf("SetBackends with a failing stale delete = %v, want a delete OpError", err)
	}
	ovsClient.strictErr = nil
}

func TestSetBackendsInstallFailure(t *testing.T) { perFamily(t, testSetBackendsInstallFailure) }

func testSetBackendsInstallFailure(t *testing.T, f family) {
	deps, controller, _, _ := testDeps(f.vip())
	svc := startService(t, deps)
	controller.installErr = errors.New("controller down")
	var opErr *OpError
	err := svc.SetBackends(context.Background(), ProtocolTCP, f.addrPort("198.19.100.10:443"), f.vip().Backends)
	if !errors.As(err, &opErr) || opErr.Op != "install" {
		t.Errorf("SetBackends = %v, want an install OpError", err)
	}
	controller.installErr = nil
}

func TestStaleFlows(t *testing.T) {
	a := zoneflows.FlowRule{Table: 20, Priority: 260, Match: "a"}
	b := zoneflows.FlowRule{Table: 20, Priority: 260, Match: "b"}
	bOtherAction := zoneflows.FlowRule{Table: 20, Priority: 260, Match: "b", Actions: "changed"}
	c := zoneflows.FlowRule{Table: 27, Priority: 100, Match: "a"}

	got := staleFlows([]zoneflows.FlowRule{a, b, c}, []zoneflows.FlowRule{bOtherAction})
	if len(got) != 2 || got[0].Match != "a" || got[1].Table != 27 {
		t.Errorf("staleFlows = %+v; identity is table+priority+match, not actions", got)
	}
	if got := staleFlows(nil, []zoneflows.FlowRule{a}); len(got) != 0 {
		t.Errorf("nothing installed, nothing stale: %+v", got)
	}
}

// secondVIP is a TCP VIP with backends of its own, so it can sit beside
// testVIP.
func secondVIP() VIP {
	v := testVIP()
	v.Address = netip.MustParseAddr("198.19.100.11")
	v.Backends = []Backend{{Address: netip.MustParseAddr("198.18.2.5"), Port: 8443}}
	return v
}

// TestStartRollsBackEveryFailure is the second review finding on #728: the
// gateway registers the service only after Start succeeds, so a Start that
// fails part-way must take back what it programmed and allocated itself.
func TestStartRollsBackEveryFailure(t *testing.T) { perFamily(t, testStartRollsBackEveryFailure) }

func testStartRollsBackEveryFailure(t *testing.T, f family) {
	tests := []struct {
		name   string
		inject func(*fakeController, *fakeGroups)
		wantOp string
	}{
		{"the second VIP's group", func(_ *fakeController, g *fakeGroups) {
			g.failAddOn = 2
			g.addErr = errors.New("group table full")
		}, "group-add"},
		{"the second VIP's flows", func(c *fakeController, _ *fakeGroups) {
			c.failOnCall = 2
			c.installErr = errors.New("switch rejected")
		}, "install"},
		{"a stale group", func(_ *fakeController, g *fakeGroups) {
			g.descs = []openflow.GroupDesc{{GroupID: GroupIDBase | 0xfffe}}
			g.failDelOn = 1
			g.delErr = errors.New("stale group busy")
		}, "group-delete"},
		{"the scaffolding", func(c *fakeController, _ *fakeGroups) {
			c.failOnCall = 3
			c.installErr = errors.New("switch rejected")
		}, "install"},
		{"the gate", func(c *fakeController, _ *fakeGroups) {
			c.failOnCall = 4
			c.installErr = errors.New("switch rejected")
		}, "install"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deps, controller, ovsClient, groups := testDeps(f.vip(), f.secondVIP())
			tt.inject(controller, groups)
			svc, err := New(deps)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			err = svc.Start(context.Background())
			var opErr *OpError
			if !errors.As(err, &opErr) || opErr.Op != tt.wantOp {
				t.Fatalf("Start = %v, want a %s OpError", err, tt.wantOp)
			}
			if svc.Active() {
				t.Fatal("a failed Start must not leave the service active")
			}
			ovsClient.mu.Lock()
			cookieDeletes := len(ovsClient.cookieDeletes)
			ovsClient.mu.Unlock()
			if cookieDeletes != 1 {
				t.Errorf("cookie deletes = %d, want one sweep of every LB flow", cookieDeletes)
			}

			// The stale group from a previous run is not Start's to keep
			// or remove on failure; everything Start installed is gone.
			groups.mu.Lock()
			for id := range groups.groups {
				if id != GroupIDBase|0xfffe {
					t.Errorf("group 0x%x left on the switch", id)
				}
			}
			groups.mu.Unlock()
			if held := deps.Allocator.Snapshot(); len(held) != 0 {
				t.Errorf("conntrack zones still held: %v", held)
			}

			// And the service starts cleanly once the fault is gone.
			controller.installErr, groups.addErr, groups.delErr = nil, nil, nil
			if err := svc.Start(context.Background()); err != nil {
				t.Fatalf("restart after rollback: %v", err)
			}
			if err := svc.Stop(context.Background()); err != nil {
				t.Fatalf("Stop: %v", err)
			}
		})
	}
}

// TestStartReportsAFailedRollback keeps the original error and adds the
// rollback's, so neither is lost.
func TestStartReportsAFailedRollback(t *testing.T) { perFamily(t, testStartReportsAFailedRollback) }

func testStartReportsAFailedRollback(t *testing.T, f family) {
	deps, controller, ovsClient, _ := testDeps(f.vip())
	controller.failOnCall = 2
	controller.installErr = errors.New("switch rejected")
	ovsClient.cookieErr = errors.New("switch gone")
	svc, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = svc.Start(context.Background())
	if !errors.Is(err, controller.installErr) || !errors.Is(err, ovsClient.cookieErr) {
		t.Fatalf("Start = %v, want both the install and the rollback failure", err)
	}
}

// TestStartRollbackRemovesTheGateWhenTheFlowDeleteFails pins the rollback
// order: the gate goes on its own before the owner-wide delete, so a
// failed owner-wide delete cannot leave it steering traffic into flows
// nobody manages, and the groups and zones are still taken back.
func TestStartRollbackRemovesTheGateWhenTheFlowDeleteFails(t *testing.T) {
	perFamily(t, testStartRollbackRemovesTheGateWhenTheFlowDeleteFails)
}

func testStartRollbackRemovesTheGateWhenTheFlowDeleteFails(t *testing.T, f family) {
	deps, _, ovsClient, groups := testDeps(f.vip())
	ctx := context.Background()
	ovsClient.statsErr = errors.New("dump-flows failed")
	ovsClient.cookieErr = errors.New("del-flows failed")
	svc, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.Start(ctx)
	if !errors.Is(err, ovsClient.statsErr) || !errors.Is(err, ovsClient.cookieErr) {
		t.Fatalf("Start = %v, want both the sweep and the rollback failure", err)
	}
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) || len(joined.Unwrap()) != 2 {
		t.Fatalf("expected the start and rollback errors joined, got %v", err)
	}
	var startErr, rollbackErr *OpError
	if parts := joined.Unwrap(); !errors.As(parts[0], &startErr) || !errors.As(parts[1], &rollbackErr) {
		t.Fatalf("both joined errors must be OpErrors, got %v", err)
	}
	if startErr.Op != "sweep" || rollbackErr.Op != "rollback" {
		t.Errorf("ops = %q, %q, want sweep, rollback", startErr.Op, rollbackErr.Op)
	}

	gate := svc.gateRule()
	for _, flow := range ovsClient.flowsUnder(CookieLoadBalancer) {
		if flow.Table == gate.Table && flow.Priority == gate.Priority {
			t.Errorf("the gate outlived a failed rollback: %+v", flow)
		}
	}
	groups.mu.Lock()
	if len(groups.groups) != 0 {
		t.Errorf("groups left on the switch: %v", groups.groups)
	}
	groups.mu.Unlock()
	if held := deps.Allocator.Snapshot(); len(held) != 0 {
		t.Errorf("the zones must be released even when a delete fails: %v", held)
	}

	ovsClient.mu.Lock()
	ovsClient.statsErr, ovsClient.cookieErr = nil, nil
	ovsClient.mu.Unlock()
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("start after a failed rollback: %v", err)
	}
	if err := svc.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

// TestAddVIPLeavesNothingWhenItFails covers the per-VIP half: a VIP whose
// flows the switch refuses leaves no group and holds no zone.
func TestAddVIPLeavesNothingWhenItFails(t *testing.T) {
	perFamily(t, testAddVIPLeavesNothingWhenItFails)
}

func testAddVIPLeavesNothingWhenItFails(t *testing.T, f family) {
	deps, controller, ovsClient, groups := testDeps()
	svc := startService(t, deps)
	before := len(deps.Allocator.Snapshot())

	controller.installErr = errors.New("switch rejected")
	var opErr *OpError
	if err := svc.AddVIP(context.Background(), f.vip()); !errors.As(err, &opErr) || opErr.Op != "install" {
		t.Fatalf("AddVIP = %v, want an install OpError", err)
	}
	controller.installErr = nil

	groups.mu.Lock()
	left := len(groups.groups)
	groups.mu.Unlock()
	if left != 0 {
		t.Errorf("%d groups left after a refused VIP", left)
	}
	if held := len(deps.Allocator.Snapshot()); held != before {
		t.Errorf("zones held = %d, want %d (the two zones every VIP shares)", held, before)
	}
	ovsClient.mu.Lock()
	deleted := len(ovsClient.strictDeletes)
	ovsClient.mu.Unlock()
	if deleted == 0 {
		t.Error("the refused batch's flows must be strict-deleted in case some went in")
	}
	if _, err := svc.GetVIP(ProtocolTCP, f.addrPort("198.19.100.10:443")); !errors.Is(err, ErrVIPNotFound) {
		t.Errorf("GetVIP = %v, want ErrVIPNotFound", err)
	}
	if err := svc.AddVIP(context.Background(), f.vip()); err != nil {
		t.Errorf("the VIP installs once the switch accepts it: %v", err)
	}
}

// TestAddVIPReportsAFailedUndo keeps the install error and adds the undo's.
func TestAddVIPReportsAFailedUndo(t *testing.T) { perFamily(t, testAddVIPReportsAFailedUndo) }

func testAddVIPReportsAFailedUndo(t *testing.T, f family) {
	deps, controller, _, groups := testDeps()
	svc := startService(t, deps)
	installErr, delErr := errors.New("switch rejected"), errors.New("group busy")
	controller.installErr, groups.delErr = installErr, delErr
	err := svc.AddVIP(context.Background(), f.vip())
	controller.installErr, groups.delErr = nil, nil
	if !errors.Is(err, installErr) || !errors.Is(err, delErr) {
		t.Fatalf("AddVIP = %v, want both the install and the undo failure", err)
	}
	var opErr *OpError
	if !errors.As(err, &opErr) || opErr.Op != "install" {
		t.Errorf("the first OpError is the cause: %v", err)
	}
}
