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

package ipc

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// routeProducerMethods are the RouteService methods of a producer.
var routeProducerMethods = []string{
	ipcv1.RouteService_Register_FullMethodName,
	ipcv1.RouteService_SyncRoutes_FullMethodName,
	ipcv1.RouteService_AddRoutes_FullMethodName,
	ipcv1.RouteService_WithdrawRoutes_FullMethodName,
	ipcv1.RouteService_EndOfSync_FullMethodName,
	ipcv1.RouteService_WatchInstalled_FullMethodName,
}

// testProducers are the producers of the class table.
var testProducers = map[string]rib.Producer{"datapath": rib.Tunnels, "routing": rib.BGP}

// fakeRoutes is a route owner that keeps each producer's routes and rules
// and touches no kernel. A set err answers every call.
type fakeRoutes struct {
	registered map[rib.Producer]bool
	routes     map[rib.Producer]map[rib.RouteKey]rib.Route
	rules      map[rib.Producer][]rib.Rule
	syncTable  int
	ended      []rib.Producer
	lost       chan rib.Producer
	// calls are the registrations and losses in their order.
	calls []string
	// session is the answer to a registration.
	session rib.Session
	// originated are the prefixes of the last EndOfSync that named any.
	originated []netip.Prefix
	// feed is what WatchInstalled sends before it returns feedErr. Without
	// a feedErr the feed stays open.
	feed    []rib.FeedEvent
	feedErr error
	err     error
}

func newFakeRoutes() *fakeRoutes {
	return &fakeRoutes{
		registered: map[rib.Producer]bool{},
		routes:     map[rib.Producer]map[rib.RouteKey]rib.Route{rib.Tunnels: {}, rib.BGP: {}},
		rules:      map[rib.Producer][]rib.Rule{},
		lost:       make(chan rib.Producer, 8),
	}
}

func (f *fakeRoutes) Lost(p rib.Producer) error {
	f.calls = append(f.calls, "lost "+string(p))
	f.lost <- p
	return f.err
}

func (f *fakeRoutes) StartSession(p rib.Producer) (rib.Session, error) {
	if f.err != nil {
		return rib.Session{}, f.err
	}
	f.registered[p] = true
	f.calls = append(f.calls, "start "+string(p))
	return f.session, nil
}

func (f *fakeRoutes) SyncRoutes(p rib.Producer, table int, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	f.syncTable = table
	f.routes[p] = map[rib.RouteKey]rib.Route{}
	return f.AddRoutes(p, routes, rules)
}

// AddRoutes answers every route it is given as not installed, so a test
// reads the round trip of each field.
func (f *fakeRoutes) AddRoutes(p rib.Producer, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	if f.err != nil {
		return nil, f.err
	}
	var states []rib.RouteStatus
	for _, route := range routes {
		f.routes[p][rib.RouteKey{Table: route.Table, Prefix: route.Prefix}] = route
		states = append(states, rib.RouteStatus{Producer: p, Route: route, Stale: true, Reason: "a lower distance holds"})
	}
	f.rules[p] = rules
	return states, nil
}

func (f *fakeRoutes) WithdrawRoutes(p rib.Producer, keys []rib.RouteKey, rules []rib.Rule) error {
	if f.err != nil {
		return f.err
	}
	for _, key := range keys {
		delete(f.routes[p], key)
	}
	f.rules[p] = rules
	return nil
}

func (f *fakeRoutes) EndOfSync(p rib.Producer) error {
	f.ended = append(f.ended, p)
	return f.err
}

func (f *fakeRoutes) EndOfSyncOriginating(p rib.Producer, originated []netip.Prefix) error {
	f.originated = originated
	return f.err
}

func (f *fakeRoutes) WatchInstalled(ctx context.Context, p rib.Producer, send func(rib.FeedEvent) error) error {
	if f.err != nil {
		return f.err
	}
	if !f.registered[p] {
		return &rib.ErrNotRegistered{Producer: p}
	}
	for _, event := range f.feed {
		if err := send(event); err != nil {
			return err
		}
	}
	if f.feedErr != nil {
		return f.feedErr
	}
	<-ctx.Done()
	return ctx.Err()
}

func (f *fakeRoutes) ListRoutes() ([]rib.RouteStatus, error) {
	if f.err != nil {
		return nil, f.err
	}
	var states []rib.RouteStatus
	for _, p := range []rib.Producer{rib.Tunnels, rib.BGP} {
		for _, route := range f.routes[p] {
			states = append(states, rib.RouteStatus{Producer: p, Route: route, Installed: true})
		}
	}
	return states, nil
}

// serveRoutes serves owner on a rib socket to this process, which is
// registered there as service. An empty service registers none.
func serveRoutes(t *testing.T, owner RouteOwner, service string) *Client {
	t.Helper()
	_, client := routeServer(t, owner, service)
	return client
}

func routeServer(t *testing.T, owner RouteOwner, service string) (*Server, *Client) {
	t.Helper()
	identity := parentIdentity(t)
	if service != "" {
		_, self := pidfdOf(t, os.Getpid())
		if err := identity.SetPeers(map[string]peercred.PidfdIdentity{service: self}); err != nil {
			t.Fatalf("SetPeers: %v", err)
		}
	}
	server, client := serve(t, &fakeNode{state: gateway.GatewayStateRunning}, Policy{
		ControlUIDs: []uint32{uint32(os.Getuid())}, Identity: identity, RouteProducers: testProducers,
	})
	if owner != nil {
		server.SetServices(Services{Routes: func() (RouteOwner, error) { return owner, nil }})
	}
	return server, client
}

// producerCalls runs every producer method of the client. The feed is one the
// owner ends or refuses.
func producerCalls(ctx context.Context, c *Client) map[string]error {
	key := rib.RouteKey{Table: rib.MainTable, Prefix: netip.MustParsePrefix("192.0.2.0/24")}
	_, syncErr := c.SyncRoutes(ctx, rib.MainTable, nil, nil)
	_, addErr := c.AddRoutes(ctx, nil, nil)
	return map[string]error{
		"Register":       c.RegisterRoutes(ctx),
		"SyncRoutes":     syncErr,
		"AddRoutes":      addErr,
		"WithdrawRoutes": c.WithdrawRoutes(ctx, []rib.RouteKey{key}, nil),
		"EndOfSync":      c.EndOfSync(ctx),
		"WatchInstalled": c.WatchInstalled(ctx, func(rib.FeedEvent) error { return nil }),
	}
}

// TestRoutePolicy_HostfwRefusedAsTunnels proves the producer is the identity
// the supervisor registered and nothing else: hostfw, a kernel process with
// the control uid, reaches no producer method, and neither does the
// supervisor, an unregistered process, or any caller under uid admission.
func TestRoutePolicy_HostfwRefusedAsTunnels(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	owner := newFakeRoutes()
	for _, service := range []string{"hostfw", "tunnels", ""} {
		client := serveRoutes(t, owner, service)
		for method, err := range producerCalls(ctx, client) {
			requireCode(t, err, codes.PermissionDenied, method+" from "+service)
		}
	}
	if len(owner.registered) != 0 || len(owner.ended) != 0 {
		t.Fatalf("a refused call reached the route owner: registered %v, ended %v", owner.registered, owner.ended)
	}

	p := Policy{ControlUIDs: []uint32{0}, Identity: parentIdentity(t), RouteProducers: testProducers}
	uidMode := Policy{ControlUIDs: []uint32{0}, DatapathUIDs: []uint32{0}, RouteProducers: testProducers}
	for _, method := range routeProducerMethods {
		if err := p.admitCaller(method, creds(0), Caller{Peer: "datapath"}); err != nil {
			t.Fatalf("admitCaller(%s, datapath) = %v, want admitted", method, err)
		}
		if err := p.admitCaller(method, creds(0), Caller{Supervisor: true}); err == nil {
			t.Fatalf("admitCaller(%s) admitted the supervisor as a route producer", method)
		}
		if err := uidMode.admitCaller(method, creds(0), Caller{Peer: "datapath"}); err == nil {
			t.Fatalf("admitCaller(%s) admitted a uid as a route producer", method)
		}
	}
}

// TestRoutePolicy_BgpCannotWithdrawTunnelsRoute proves a withdrawal reaches
// the route owner as the producer of the connection: the routing process
// names a route tunnels holds, and only its own route of that prefix goes.
func TestRoutePolicy_BgpCannotWithdrawTunnelsRoute(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	route := rib.Route{
		Table: rib.MainTable, Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		NextHops: []rib.NextHop{{Interface: "wg0"}},
	}
	key := rib.RouteKey{Table: route.Table, Prefix: route.Prefix}
	owner := newFakeRoutes()
	owner.routes[rib.Tunnels][key] = route
	owner.routes[rib.BGP][key] = route

	bgp := serveRoutes(t, owner, "routing")
	if err := bgp.WithdrawRoutes(ctx, []rib.RouteKey{key}, nil); err != nil {
		t.Fatalf("WithdrawRoutes: %v", err)
	}
	if _, held := owner.routes[rib.BGP][key]; held {
		t.Fatal("the withdrawal did not reach bgp's own route")
	}
	if _, held := owner.routes[rib.Tunnels][key]; !held {
		t.Fatal("bgp withdrew the route of tunnels")
	}
	_, err := bgp.ListRoutes(ctx)
	requireCode(t, err, codes.PermissionDenied, "ListRoutes from a producer")
}

// TestRouteService_CarriesEveryField proves each route, rule and answer
// arrives whole, as the producer of the connection.
func TestRouteService_CarriesEveryField(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	owner := newFakeRoutes()
	tunnels := serveRoutes(t, owner, "datapath")
	routes := []rib.Route{
		{Table: 100, Prefix: netip.MustParsePrefix("192.0.2.0/24"), NextHops: []rib.NextHop{{Interface: "wg0"}}},
		{Table: 100, Prefix: netip.MustParsePrefix("2001:db8::/32"), Internal: true, Advertised: true, NextHops: []rib.NextHop{
			{Gateway: netip.MustParseAddr("fe80::1"), Interface: "eth0"},
			{Gateway: netip.MustParseAddr("2001:db8::1")},
		}},
	}
	rules := []rib.Rule{
		{Priority: 200, Table: 100, Src: netip.MustParsePrefix("198.51.100.0/24")},
		{Priority: 201, Table: 100, Src: netip.MustParsePrefix("2001:db8:1::/48"), Dst: netip.MustParsePrefix("2001:db8:2::/48")},
	}
	want := []rib.RouteStatus{
		{Producer: rib.Tunnels, Route: routes[0], Stale: true, Reason: "a lower distance holds"},
		{Producer: rib.Tunnels, Route: routes[1], Stale: true, Reason: "a lower distance holds"},
	}

	if err := tunnels.RegisterRoutes(ctx); err != nil || !owner.registered[rib.Tunnels] {
		t.Fatalf("RegisterRoutes = %v, registered %v", err, owner.registered)
	}
	got, err := tunnels.SyncRoutes(ctx, 100, routes, rules)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("SyncRoutes = %+v, %v; want %+v", got, err, want)
	}
	if owner.syncTable != 100 || !reflect.DeepEqual(owner.rules[rib.Tunnels], rules) {
		t.Fatalf("the owner got table %d and rules %+v", owner.syncTable, owner.rules[rib.Tunnels])
	}
	if got, err = tunnels.AddRoutes(ctx, routes, rules); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("AddRoutes = %+v, %v; want %+v", got, err, want)
	}
	if err := tunnels.WithdrawRoutes(ctx, nil, rules[:1]); err != nil || !reflect.DeepEqual(owner.rules[rib.Tunnels], rules[:1]) {
		t.Fatalf("WithdrawRoutes = %v, rules %+v", err, owner.rules[rib.Tunnels])
	}
	if err := tunnels.EndOfSync(ctx); err != nil || !reflect.DeepEqual(owner.ended, []rib.Producer{rib.Tunnels}) {
		t.Fatalf("EndOfSync = %v, ended %v", err, owner.ended)
	}

	server, supervisor := serve(t, &fakeNode{state: gateway.GatewayStateRunning}, selfPolicy())
	server.SetServices(Services{Routes: func() (RouteOwner, error) { return owner, nil }})
	delete(owner.routes[rib.Tunnels], rib.RouteKey{Table: 100, Prefix: routes[0].Prefix})
	listed, err := supervisor.ListRoutes(ctx)
	if wantList := []rib.RouteStatus{{Producer: rib.Tunnels, Route: routes[1], Installed: true}}; err != nil || !reflect.DeepEqual(listed, wantList) {
		t.Fatalf("ListRoutes = %+v, %v; want %+v", listed, err, wantList)
	}
}

// TestRouteService_RefusesAMalformedRequest proves each unparsable or
// contradictory field refuses the whole request before the route owner.
func TestRouteService_RefusesAMalformedRequest(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	owner := newFakeRoutes()
	client := serveRoutes(t, owner, "datapath")
	v4 := ipcv1.AddressFamily_ADDRESS_FAMILY_IPV4
	good := &ipcv1.Route{Family: v4, Table: 254, Prefix: "192.0.2.0/24"}

	for name, bad := range map[string]*ipcv1.Route{
		"no prefix":           {Family: v4, Table: 254},
		"an absent route":     nil,
		"no family":           {Table: 254, Prefix: "192.0.2.0/24"},
		"the other family":    {Family: v4, Table: 254, Prefix: "2001:db8::/32"},
		"a gateway not an IP": {Family: v4, Table: 254, Prefix: "192.0.2.0/24", NextHops: []*ipcv1.NextHop{{Gateway: "gw"}}},
	} {
		routes := []*ipcv1.Route{good, bad}
		_, err := client.routes.SyncRoutes(ctx, &ipcv1.SyncRoutesRequest{Table: 254, Routes: routes})
		requireCode(t, err, codes.InvalidArgument, "SyncRoutes with "+name)
		_, err = client.routes.AddRoutes(ctx, &ipcv1.AddRoutesRequest{Routes: routes})
		requireCode(t, err, codes.InvalidArgument, "AddRoutes with "+name)
		if bad.GetNextHops() == nil {
			_, err = client.routes.WithdrawRoutes(ctx, &ipcv1.WithdrawRoutesRequest{
				Routes: []*ipcv1.RouteKey{{Family: bad.GetFamily(), Table: 254, Prefix: bad.GetPrefix()}},
			})
			requireCode(t, err, codes.InvalidArgument, "WithdrawRoutes with "+name)
		}
	}
	for name, bad := range map[string]*ipcv1.RouteRule{
		"no source":         {Priority: 1, Table: 100},
		"a bad destination": {Priority: 1, Table: 100, Source: "192.0.2.0/24", Destination: "x"},
	} {
		rules := []*ipcv1.RouteRule{bad}
		_, err := client.routes.SyncRoutes(ctx, &ipcv1.SyncRoutesRequest{Table: 100, Rules: rules})
		requireCode(t, err, codes.InvalidArgument, "SyncRoutes with "+name)
		_, err = client.routes.AddRoutes(ctx, &ipcv1.AddRoutesRequest{Rules: rules})
		requireCode(t, err, codes.InvalidArgument, "AddRoutes with "+name)
		_, err = client.routes.WithdrawRoutes(ctx, &ipcv1.WithdrawRoutesRequest{Rules: rules})
		requireCode(t, err, codes.InvalidArgument, "WithdrawRoutes with "+name)
	}
	if len(owner.routes[rib.Tunnels]) != 0 || len(owner.rules) != 0 {
		t.Fatalf("a refused request reached the owner: %v, %v", owner.routes, owner.rules)
	}

	// The client refuses a number the wire cannot carry.
	var invalid *rib.ErrInvalidRoute
	badTable := rib.Route{Table: -1, Prefix: netip.MustParsePrefix("192.0.2.0/24")}
	_, syncErr := client.SyncRoutes(ctx, -1, nil, nil)
	_, addErr := client.AddRoutes(ctx, []rib.Route{badTable}, nil)
	_, ruleErr := client.AddRoutes(ctx, nil, []rib.Rule{{Priority: -1, Table: 1}})
	for name, err := range map[string]error{
		"SyncRoutes table": syncErr, "route table": addErr, "rule priority": ruleErr,
		"key table":  client.WithdrawRoutes(ctx, []rib.RouteKey{{Table: -1, Prefix: badTable.Prefix}}, nil),
		"rule table": client.WithdrawRoutes(ctx, nil, []rib.Rule{{Priority: 1, Table: -1}}),
	} {
		if !errors.As(err, &invalid) {
			t.Fatalf("%s -1: err = %v, want *rib.ErrInvalidRoute", name, err)
		}
	}
}

// TestRouteService_ErrorCodes proves each refusal of the route owner, and
// its absence, reaches the caller with the code a producer acts on.
func TestRouteService_ErrorCodes(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	for _, tc := range []struct {
		err  error
		want codes.Code
	}{
		{rib.ErrNotStarted, codes.Unavailable},
		{&gateway.ErrServiceNotActive{Service: gateway.ServiceRIB}, codes.Unavailable},
		{&gateway.ErrServiceNotActive{Service: gateway.ServiceRIB, NotConfigured: true}, codes.FailedPrecondition},
		{&rib.ErrUnknownProducer{Producer: rib.Tunnels}, codes.FailedPrecondition},
		{&rib.ErrNotRegistered{Producer: rib.Tunnels}, codes.FailedPrecondition},
		{&rib.ErrInvalidRoute{Subject: "route", Reason: "no next hop"}, codes.InvalidArgument},
		{&rib.ErrKernel{Operation: "add", Subject: "route", Cause: errors.New("EPERM")}, codes.Internal},
	} {
		owner := newFakeRoutes()
		owner.err = tc.err
		for method, err := range producerCalls(ctx, serveRoutes(t, owner, "datapath")) {
			requireCode(t, err, tc.want, method+": "+tc.err.Error())
		}
		server, supervisor := serve(t, &fakeNode{state: gateway.GatewayStateRunning}, selfPolicy())
		server.SetServices(Services{Routes: func() (RouteOwner, error) { return owner, nil }})
		_, err := supervisor.ListRoutes(ctx)
		requireCode(t, err, tc.want, "ListRoutes: "+tc.err.Error())

		// The owner itself is what is missing.
		server.SetServices(Services{Routes: func() (RouteOwner, error) { return nil, tc.err }})
		_, err = supervisor.ListRoutes(ctx)
		requireCode(t, err, tc.want, "ListRoutes without an owner: "+tc.err.Error())
	}

	// A process that is not rib hosts no route owner.
	client := serveRoutes(t, nil, "datapath")
	for method, err := range producerCalls(ctx, client) {
		requireCode(t, err, codes.FailedPrecondition, method+" without a route owner")
	}
}
