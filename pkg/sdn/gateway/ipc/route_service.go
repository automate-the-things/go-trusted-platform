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
	"fmt"
	"math"
	"net/netip"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// listRoutesMaxBytes is the largest ListRoutes answer the client reads: it
// holds the routes of every producer, more than gRPC's default 4 MiB.
const listRoutesMaxBytes = 64 << 20

// RouteOwner is the route owner RouteService drives; *rib.RIB implements it.
type RouteOwner interface {
	// StartSession registers the producer.
	StartSession(p rib.Producer) (rib.Session, error)
	// Lost says that the producer's connection ended.
	Lost(p rib.Producer) error
	SyncRoutes(p rib.Producer, table int, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error)
	AddRoutes(p rib.Producer, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error)
	WithdrawRoutes(p rib.Producer, keys []rib.RouteKey, rules []rib.Rule) error
	EndOfSync(p rib.Producer) error
	// EndOfSyncOriginating is EndOfSync with the prefixes the producer
	// advertises without a route of its own.
	EndOfSyncOriginating(p rib.Producer, originated []netip.Prefix) error
	// WatchInstalled gives send the producer's feed until ctx or the feed
	// ends, or send fails.
	WatchInstalled(ctx context.Context, p rib.Producer, send func(rib.FeedEvent) error) error
	ListRoutes() ([]rib.RouteStatus, error)
}

// routeOwner is the process's running route owner.
func (s *Server) routeOwner() (RouteOwner, error) {
	routes := s.loadServices().Routes
	if routes == nil {
		return nil, routeError(&gateway.ErrServiceNotActive{Service: gateway.ServiceRIB, NotConfigured: true})
	}
	owner, err := routes()
	if err != nil {
		return nil, routeError(err)
	}
	return owner, nil
}

// producerCall is the route owner and the producer a call is for. The
// producer comes from the connection's binding, never from the request.
func (s *Server) producerCall(ctx context.Context) (RouteOwner, rib.Producer, error) {
	bound := s.policy.boundCaller(ctx)
	producer, ok := s.policy.routeProducer(bound)
	if !ok {
		return nil, "", status.Errorf(codes.PermissionDenied, "%s is not a route producer", bound)
	}
	owner, err := s.routeOwner()
	return owner, producer, err
}

// routeError is a route owner's error as a gRPC status.
func routeError(err error) error {
	if err == nil {
		return nil
	}
	var (
		inactive   *gateway.ErrServiceNotActive
		invalid    *rib.ErrInvalidRoute
		unknown    *rib.ErrUnknownProducer
		unregister *rib.ErrNotRegistered
		behind     *rib.ErrFeedBehind
	)
	code := codes.Internal
	switch {
	case errors.As(err, &invalid):
		code = codes.InvalidArgument
	case errors.As(err, &unknown), errors.As(err, &unregister):
		code = codes.FailedPrecondition
	case errors.As(err, &behind):
		code = codes.ResourceExhausted
	case errors.As(err, &inactive):
		code = codes.Unavailable
		if inactive.NotConfigured {
			code = codes.FailedPrecondition
		}
	case errors.Is(err, rib.ErrNotStarted):
		code = codes.Unavailable
	}
	return status.Error(code, err.Error())
}

// Register implements RouteService.
func (s *Server) Register(ctx context.Context, _ *ipcv1.RegisterRequest) (*ipcv1.RegisterResponse, error) {
	owner, producer, err := s.producerCall(ctx)
	if err != nil {
		return nil, err
	}
	session, err := s.registerProducer(ctx, owner, producer)
	if err != nil {
		return nil, err
	}
	return sessionToWire(session)
}

// SyncRoutes implements RouteService.
func (s *Server) SyncRoutes(ctx context.Context, req *ipcv1.SyncRoutesRequest) (*ipcv1.SyncRoutesResponse, error) {
	owner, producer, err := s.producerCall(ctx)
	if err != nil {
		return nil, err
	}
	routes, rules, err := changeFromWire(req.GetRoutes(), req.GetRules())
	if err != nil {
		return nil, routeError(err)
	}
	missing, err := owner.SyncRoutes(producer, int(req.GetTable()), routes, rules)
	if err != nil {
		return nil, routeError(err)
	}
	states, err := statesToWire(missing)
	if err != nil {
		return nil, routeError(err)
	}
	return &ipcv1.SyncRoutesResponse{NotInstalled: states}, nil
}

// AddRoutes implements RouteService.
func (s *Server) AddRoutes(ctx context.Context, req *ipcv1.AddRoutesRequest) (*ipcv1.AddRoutesResponse, error) {
	owner, producer, err := s.producerCall(ctx)
	if err != nil {
		return nil, err
	}
	routes, rules, err := changeFromWire(req.GetRoutes(), req.GetRules())
	if err != nil {
		return nil, routeError(err)
	}
	missing, err := owner.AddRoutes(producer, routes, rules)
	if err != nil {
		return nil, routeError(err)
	}
	states, err := statesToWire(missing)
	if err != nil {
		return nil, routeError(err)
	}
	return &ipcv1.AddRoutesResponse{NotInstalled: states}, nil
}

// WithdrawRoutes implements RouteService.
func (s *Server) WithdrawRoutes(ctx context.Context, req *ipcv1.WithdrawRoutesRequest) (*ipcv1.WithdrawRoutesResponse, error) {
	owner, producer, err := s.producerCall(ctx)
	if err != nil {
		return nil, err
	}
	keys := make([]rib.RouteKey, 0, len(req.GetRoutes()))
	for _, key := range req.GetRoutes() {
		named, err := keyFromWire(key)
		if err != nil {
			return nil, routeError(err)
		}
		keys = append(keys, named)
	}
	rules, err := rulesFromWire(req.GetRules())
	if err != nil {
		return nil, routeError(err)
	}
	if err := owner.WithdrawRoutes(producer, keys, rules); err != nil {
		return nil, routeError(err)
	}
	return &ipcv1.WithdrawRoutesResponse{}, nil
}

// EndOfSync implements RouteService.
func (s *Server) EndOfSync(ctx context.Context, req *ipcv1.EndOfSyncRequest) (*ipcv1.EndOfSyncResponse, error) {
	owner, producer, err := s.producerCall(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetOriginated() == nil {
		err = owner.EndOfSync(producer)
	} else {
		var originated []netip.Prefix
		if originated, err = originatedFromWire(req.GetOriginated()); err == nil {
			err = owner.EndOfSyncOriginating(producer, originated)
		}
	}
	if err != nil {
		return nil, routeError(err)
	}
	return &ipcv1.EndOfSyncResponse{}, nil
}

// WatchInstalled implements RouteService: the caller's own routes, for as long
// as the caller is registered.
func (s *Server) WatchInstalled(_ *ipcv1.WatchInstalledRequest, stream grpc.ServerStreamingServer[ipcv1.WatchInstalledResponse]) error {
	s.openFeeds.Add(1)
	defer s.openFeeds.Add(-1)
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	defer context.AfterFunc(s.serving, cancel)()
	owner, producer, err := s.producerCall(ctx)
	if err != nil {
		return err
	}
	var sendErr error
	err = owner.WatchInstalled(ctx, producer, func(event rib.FeedEvent) error {
		w, err := feedEventToWire(event)
		if err != nil {
			return err
		}
		sendErr = stream.Send(w)
		return sendErr
	})
	switch {
	case sendErr != nil:
		return sendErr
	case stream.Context().Err() != nil:
		return status.FromContextError(stream.Context().Err()).Err()
	case s.serving.Err() != nil:
		return status.Error(codes.Unavailable, "the route owner is stopping")
	}
	return routeError(err)
}

// ListRoutes implements RouteService: the routes of every producer.
func (s *Server) ListRoutes(context.Context, *ipcv1.ListRoutesRequest) (*ipcv1.ListRoutesResponse, error) {
	owner, err := s.routeOwner()
	if err != nil {
		return nil, err
	}
	held, err := owner.ListRoutes()
	if err != nil {
		return nil, routeError(err)
	}
	states, err := statesToWire(held)
	if err != nil {
		return nil, routeError(err)
	}
	return &ipcv1.ListRoutesResponse{Routes: states}, nil
}

// RegisterRoutes opens the caller's session as a route producer. The `rib`
// process takes the producer from the connection.
func (c *Client) RegisterRoutes(ctx context.Context) error {
	_, err := c.StartSession(ctx)
	return err
}

// StartSession is RegisterRoutes, and returns the families whose kernel routes
// stayed untouched since the caller's loss and the deadline of its sync.
func (c *Client) StartSession(ctx context.Context) (rib.Session, error) {
	resp, err := c.routes.Register(ctx, &ipcv1.RegisterRequest{})
	if err != nil {
		return rib.Session{}, err
	}
	return sessionFromWire(resp)
}

// SyncRoutes makes routes and rules the caller's whole set of one table. It
// returns the routes of the request that are not installed.
func (c *Client) SyncRoutes(ctx context.Context, table int, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	number, err := numberToWire("table", table)
	if err != nil {
		return nil, err
	}
	wireRoutes, wireRules, err := changeToWire(routes, rules)
	if err != nil {
		return nil, err
	}
	resp, err := c.routes.SyncRoutes(ctx, &ipcv1.SyncRoutesRequest{Table: number, Routes: wireRoutes, Rules: wireRules})
	if err != nil {
		return nil, err
	}
	return statesFromWire(resp.GetNotInstalled())
}

// AddRoutes adds or changes routes and rules of the caller. It returns the
// routes of the request that are not installed.
func (c *Client) AddRoutes(ctx context.Context, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	wireRoutes, wireRules, err := changeToWire(routes, rules)
	if err != nil {
		return nil, err
	}
	resp, err := c.routes.AddRoutes(ctx, &ipcv1.AddRoutesRequest{Routes: wireRoutes, Rules: wireRules})
	if err != nil {
		return nil, err
	}
	return statesFromWire(resp.GetNotInstalled())
}

// WithdrawRoutes removes routes and rules of the caller. One it does not
// hold is left alone.
func (c *Client) WithdrawRoutes(ctx context.Context, keys []rib.RouteKey, rules []rib.Rule) error {
	req := &ipcv1.WithdrawRoutesRequest{Routes: make([]*ipcv1.RouteKey, 0, len(keys))}
	for _, key := range keys {
		w, err := keyToWire(key)
		if err != nil {
			return err
		}
		req.Routes = append(req.Routes, w)
	}
	var err error
	if req.Rules, err = rulesToWire(rules); err != nil {
		return err
	}
	_, err = c.routes.WithdrawRoutes(ctx, req)
	return err
}

// EndOfSync removes the caller's routes and rules that it has not sent since
// it registered.
func (c *Client) EndOfSync(ctx context.Context) error {
	_, err := c.routes.EndOfSync(ctx, &ipcv1.EndOfSyncRequest{})
	return err
}

// EndOfSyncOriginating is EndOfSync, and names every prefix the caller
// advertises without a route of its own. See rib.RIB.EndOfSyncOriginating.
func (c *Client) EndOfSyncOriginating(ctx context.Context, originated []netip.Prefix) error {
	w := &ipcv1.OriginatedPrefixes{}
	for _, prefix := range originated {
		w.Prefixes = append(w.Prefixes, prefix.String())
	}
	_, err := c.routes.EndOfSync(ctx, &ipcv1.EndOfSyncRequest{Originated: w})
	return err
}

// WatchInstalled gives each the caller's feed: every route `rib` holds for it,
// the end of that snapshot, then each change. It returns when ctx ends, when
// each fails, and when `rib` ends the feed. The caller opens it again then,
// and a gap in the numbers is such an end too: ErrFeedGap.
func (c *Client) WatchInstalled(ctx context.Context, each func(rib.FeedEvent) error) error {
	// Leaving the function ends the stream.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := c.routes.WatchInstalled(ctx, &ipcv1.WatchInstalledRequest{})
	if err != nil {
		return err
	}
	for want := uint64(1); ; want++ {
		w, err := stream.Recv()
		if err != nil {
			return err
		}
		event, err := feedEventFromWire(w)
		if err != nil {
			return err
		}
		if event.Sequence != want {
			return &ErrFeedGap{Want: want, Got: event.Sequence}
		}
		if err := each(event); err != nil {
			return err
		}
	}
}

// ListRoutes returns the routes of every producer. Only the supervisor may
// call it.
func (c *Client) ListRoutes(ctx context.Context) ([]rib.RouteStatus, error) {
	resp, err := c.routes.ListRoutes(ctx, &ipcv1.ListRoutesRequest{}, grpc.MaxCallRecvMsgSize(listRoutesMaxBytes))
	if err != nil {
		return nil, err
	}
	return statesFromWire(resp.GetRoutes())
}

func familyOf(prefix netip.Prefix) ipcv1.AddressFamily {
	if prefix.Addr().Is4() {
		return ipcv1.AddressFamily_ADDRESS_FAMILY_IPV4
	}
	return ipcv1.AddressFamily_ADDRESS_FAMILY_IPV6
}

// wireFamilies are the address families on the wire.
var wireFamilies = map[rib.Family]ipcv1.AddressFamily{
	rib.IPv4: ipcv1.AddressFamily_ADDRESS_FAMILY_IPV4,
	rib.IPv6: ipcv1.AddressFamily_ADDRESS_FAMILY_IPV6,
}

func familyToWire(family rib.Family) (ipcv1.AddressFamily, error) {
	w, ok := wireFamilies[family]
	if !ok {
		return 0, &ErrDocument{Document: "address family", Cause: fmt.Errorf("unknown family %q", family)}
	}
	return w, nil
}

func familyFromWire(w ipcv1.AddressFamily) (rib.Family, error) {
	for family, known := range wireFamilies {
		if known == w {
			return family, nil
		}
	}
	return "", &ErrDocument{Document: "address family", Cause: fmt.Errorf("unknown family %s", w)}
}

func sessionToWire(session rib.Session) (*ipcv1.RegisterResponse, error) {
	resp := &ipcv1.RegisterResponse{DeadlineBoottimeNano: int64(session.Deadline)}
	for _, family := range session.Preserved {
		w, err := familyToWire(family)
		if err != nil {
			return nil, routeError(err)
		}
		resp.Preserved = append(resp.Preserved, w)
	}
	return resp, nil
}

func sessionFromWire(w *ipcv1.RegisterResponse) (rib.Session, error) {
	session := rib.Session{Deadline: time.Duration(w.GetDeadlineBoottimeNano())}
	for _, named := range w.GetPreserved() {
		family, err := familyFromWire(named)
		if err != nil {
			return rib.Session{}, err
		}
		session.Preserved = append(session.Preserved, family)
	}
	return session, nil
}

func originatedFromWire(w *ipcv1.OriginatedPrefixes) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(w.GetPrefixes()))
	for _, text := range w.GetPrefixes() {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return nil, &rib.ErrInvalidRoute{Subject: fmt.Sprintf("originated prefix %q", text), Reason: err.Error()}
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// prefixFromWire parses a prefix and checks it is of the family named.
func prefixFromWire(family ipcv1.AddressFamily, text string) (netip.Prefix, error) {
	subject := fmt.Sprintf("prefix %q", text)
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, &rib.ErrInvalidRoute{Subject: subject, Reason: err.Error()}
	}
	if familyOf(prefix) != family {
		return netip.Prefix{}, &rib.ErrInvalidRoute{Subject: subject, Reason: "not of the family " + family.String()}
	}
	return prefix, nil
}

// numberToWire is a table or a priority on the wire.
func numberToWire(what string, n int) (uint32, error) {
	if n < 0 || int64(n) > math.MaxUint32 {
		return 0, &rib.ErrInvalidRoute{Subject: fmt.Sprintf("%s %d", what, n), Reason: "out of range"}
	}
	return uint32(n), nil
}

func keyFromWire(w *ipcv1.RouteKey) (rib.RouteKey, error) {
	prefix, err := prefixFromWire(w.GetFamily(), w.GetPrefix())
	if err != nil {
		return rib.RouteKey{}, err
	}
	return rib.RouteKey{Table: int(w.GetTable()), Prefix: prefix}, nil
}

func keyToWire(key rib.RouteKey) (*ipcv1.RouteKey, error) {
	table, err := numberToWire("table", key.Table)
	if err != nil {
		return nil, err
	}
	return &ipcv1.RouteKey{Family: familyOf(key.Prefix), Table: table, Prefix: key.Prefix.String()}, nil
}

func feedEventToWire(event rib.FeedEvent) (*ipcv1.WatchInstalledResponse, error) {
	w := &ipcv1.WatchInstalledResponse{Sequence: event.Sequence}
	switch {
	case event.Route != nil:
		states, err := statesToWire([]rib.RouteStatus{*event.Route})
		if err != nil {
			return nil, err
		}
		w.Event = &ipcv1.WatchInstalledResponse_Route{Route: states[0]}
	case event.Removed != nil:
		key, err := keyToWire(*event.Removed)
		if err != nil {
			return nil, err
		}
		w.Event = &ipcv1.WatchInstalledResponse_Removed{Removed: key}
	case event.SnapshotEnd:
		w.Event = &ipcv1.WatchInstalledResponse_SnapshotEnd{SnapshotEnd: &ipcv1.SnapshotEnd{}}
	case event.PreservedLost != "":
		family, err := familyToWire(event.PreservedLost)
		if err != nil {
			return nil, err
		}
		w.Event = &ipcv1.WatchInstalledResponse_PreservedLost{PreservedLost: family}
	default:
		return nil, &ErrDocument{Document: "feed message", Cause: errors.New("no event")}
	}
	return w, nil
}

func feedEventFromWire(w *ipcv1.WatchInstalledResponse) (rib.FeedEvent, error) {
	event := rib.FeedEvent{Sequence: w.GetSequence()}
	switch e := w.GetEvent().(type) {
	case *ipcv1.WatchInstalledResponse_Route:
		states, err := statesFromWire([]*ipcv1.RouteState{e.Route})
		if err != nil {
			return rib.FeedEvent{}, err
		}
		event.Route = &states[0]
	case *ipcv1.WatchInstalledResponse_SnapshotEnd:
		event.SnapshotEnd = true
	case *ipcv1.WatchInstalledResponse_Removed:
		key, err := keyFromWire(e.Removed)
		if err != nil {
			return rib.FeedEvent{}, &ErrDocument{Document: "removed route", Cause: err}
		}
		event.Removed = &key
	case *ipcv1.WatchInstalledResponse_PreservedLost:
		family, err := familyFromWire(e.PreservedLost)
		if err != nil {
			return rib.FeedEvent{}, err
		}
		event.PreservedLost = family
	default:
		return rib.FeedEvent{}, &ErrDocument{Document: "feed message", Cause: errors.New("no event this version knows")}
	}
	return event, nil
}

func changeFromWire(wireRoutes []*ipcv1.Route, wireRules []*ipcv1.RouteRule) ([]rib.Route, []rib.Rule, error) {
	routes := make([]rib.Route, 0, len(wireRoutes))
	for _, w := range wireRoutes {
		route, err := routeFromWire(w)
		if err != nil {
			return nil, nil, err
		}
		routes = append(routes, route)
	}
	rules, err := rulesFromWire(wireRules)
	return routes, rules, err
}

func changeToWire(routes []rib.Route, rules []rib.Rule) ([]*ipcv1.Route, []*ipcv1.RouteRule, error) {
	wireRoutes := make([]*ipcv1.Route, 0, len(routes))
	for _, route := range routes {
		w, err := routeToWire(route)
		if err != nil {
			return nil, nil, err
		}
		wireRoutes = append(wireRoutes, w)
	}
	wireRules, err := rulesToWire(rules)
	return wireRoutes, wireRules, err
}

func routeFromWire(w *ipcv1.Route) (rib.Route, error) {
	prefix, err := prefixFromWire(w.GetFamily(), w.GetPrefix())
	if err != nil {
		return rib.Route{}, err
	}
	route := rib.Route{Table: int(w.GetTable()), Prefix: prefix, Internal: w.GetInternal(), Advertised: w.GetAdvertised()}
	for _, hop := range w.GetNextHops() {
		next := rib.NextHop{Interface: hop.GetInterface()}
		if text := hop.GetGateway(); text != "" {
			if next.Gateway, err = netip.ParseAddr(text); err != nil {
				return rib.Route{}, &rib.ErrInvalidRoute{
					Subject: "route " + prefix.String(), Reason: fmt.Sprintf("next hop %q: %v", text, err),
				}
			}
		}
		route.NextHops = append(route.NextHops, next)
	}
	return route, nil
}

func routeToWire(route rib.Route) (*ipcv1.Route, error) {
	table, err := numberToWire("table", route.Table)
	if err != nil {
		return nil, err
	}
	w := &ipcv1.Route{
		Family: familyOf(route.Prefix), Table: table, Prefix: route.Prefix.String(),
		Internal: route.Internal, Advertised: route.Advertised,
	}
	for _, hop := range route.NextHops {
		wireHop := &ipcv1.NextHop{Interface: hop.Interface}
		if hop.Gateway.IsValid() {
			wireHop.Gateway = hop.Gateway.String()
		}
		w.NextHops = append(w.NextHops, wireHop)
	}
	return w, nil
}

func rulesFromWire(wireRules []*ipcv1.RouteRule) ([]rib.Rule, error) {
	rules := make([]rib.Rule, 0, len(wireRules))
	for _, w := range wireRules {
		rule := rib.Rule{Priority: int(w.GetPriority()), Table: int(w.GetTable())}
		var err error
		if rule.Src, err = netip.ParsePrefix(w.GetSource()); err != nil {
			return nil, &rib.ErrInvalidRoute{Subject: "rule", Reason: "source: " + err.Error()}
		}
		if text := w.GetDestination(); text != "" {
			if rule.Dst, err = netip.ParsePrefix(text); err != nil {
				return nil, &rib.ErrInvalidRoute{Subject: "rule", Reason: "destination: " + err.Error()}
			}
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func rulesToWire(rules []rib.Rule) ([]*ipcv1.RouteRule, error) {
	wireRules := make([]*ipcv1.RouteRule, 0, len(rules))
	for _, rule := range rules {
		priority, err := numberToWire("priority", rule.Priority)
		if err != nil {
			return nil, err
		}
		table, err := numberToWire("table", rule.Table)
		if err != nil {
			return nil, err
		}
		w := &ipcv1.RouteRule{Priority: priority, Table: table, Source: rule.Src.String()}
		if rule.Dst.IsValid() {
			w.Destination = rule.Dst.String()
		}
		wireRules = append(wireRules, w)
	}
	return wireRules, nil
}

func statesToWire(states []rib.RouteStatus) ([]*ipcv1.RouteState, error) {
	out := make([]*ipcv1.RouteState, 0, len(states))
	for _, st := range states {
		route, err := routeToWire(st.Route)
		if err != nil {
			return nil, err
		}
		out = append(out, &ipcv1.RouteState{
			Producer: string(st.Producer), Route: route, Installed: st.Installed, Stale: st.Stale, Reason: st.Reason,
		})
	}
	return out, nil
}

func statesFromWire(states []*ipcv1.RouteState) ([]rib.RouteStatus, error) {
	out := make([]rib.RouteStatus, 0, len(states))
	for _, w := range states {
		route, err := routeFromWire(w.GetRoute())
		if err != nil {
			return nil, &ErrDocument{Document: "route state", Cause: err}
		}
		out = append(out, rib.RouteStatus{
			Producer: rib.Producer(w.GetProducer()), Route: route,
			Installed: w.GetInstalled(), Stale: w.GetStale(), Reason: w.GetReason(),
		})
	}
	return out, nil
}
