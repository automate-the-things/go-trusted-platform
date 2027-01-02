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

package bgp

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

const (
	// routeOwnerRetry is the pause before the producer tries a route owner
	// again that is away or refused it. It doubles up to routeOwnerRetryMax
	// while the owner takes nothing.
	routeOwnerRetry    = 100 * time.Millisecond
	routeOwnerRetryMax = 5 * time.Second
	// routeOwnerPatience bounds the withdrawal of the routes at a planned
	// stop.
	routeOwnerPatience = 5 * time.Second
	// routeMissingRetry is the time between two attempts at the learned routes
	// the owner does not have installed: a next hop may be reachable by now.
	routeMissingRetry = 10 * time.Second
	// routeBatch bounds the routes of one request, so that a full table does
	// not become one message.
	routeBatch = 4096
)

// RouteOwner is the owner of the kernel's routes as the speaker sees it. The
// owner knows the speaker from the way it is reached, so no call names it.
type RouteOwner interface {
	// WaitSession waits for a session numbered above after and returns its
	// number. The owner forgets the registration with its session.
	WaitSession(ctx context.Context, after uint64) (uint64, error)
	// Register announces the speaker on the current session.
	Register(ctx context.Context) error
	// AddRoutes adds or changes routes and returns those not installed.
	AddRoutes(ctx context.Context, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error)
	// WithdrawRoutes removes routes of the speaker.
	WithdrawRoutes(ctx context.Context, keys []rib.RouteKey, rules []rib.Rule) error
	// EndOfSync says that the speaker has sent its whole set.
	EndOfSync(ctx context.Context) error
	// WatchInstalled gives each the speaker's feed of routes: a snapshot, its
	// end, then every change. It returns when the feed ends.
	WatchInstalled(ctx context.Context, each func(rib.FeedEvent) error) error
}

// WithRouteOwner makes the speaker hand the unicast routes it learns to owner
// for the kernel's main table, and advertise a learned unicast route only
// while owner names it installed.
func WithRouteOwner(owner RouteOwner) SpeakerOption {
	return func(s *Speaker) { s.routeOwner = owner }
}

// ribProducer hands the learned routes to the route owner and tells the
// export gate which of them are installed.
type ribProducer struct {
	owner  RouteOwner
	gate   *exportGate
	logger *slog.Logger

	// mu guards learned, changed and missing.
	mu      sync.Mutex
	learned map[rib.RouteKey]rib.Route
	// changed names the routes that differ from what the owner was sent.
	changed map[rib.RouteKey]struct{}
	// missing names the routes the feed says are not installed.
	missing map[rib.RouteKey]struct{}
	// wake holds one token while changed is not empty.
	wake chan struct{}

	// sent names what the owner may hold. Only run touches it, and
	// withdrawAll once run has returned.
	sent map[rib.RouteKey]struct{}
}

func newRibProducer(owner RouteOwner, gate *exportGate, logger *slog.Logger) *ribProducer {
	return &ribProducer{
		owner: owner, gate: gate, logger: logger,
		learned: make(map[rib.RouteKey]rib.Route), changed: make(map[rib.RouteKey]struct{}),
		missing: make(map[rib.RouteKey]struct{}),
		wake:    make(chan struct{}, 1), sent: make(map[rib.RouteKey]struct{}),
	}
}

func bgpRouteKey(prefix netip.Prefix) rib.RouteKey {
	return rib.RouteKey{Table: rib.MainTable, Prefix: prefix}
}

// learn records the best route of a prefix.
func (p *ribProducer) learn(route rib.Route) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := bgpRouteKey(route.Prefix)
	p.learned[key] = route
	p.changedLocked(key)
}

// forget records that a prefix has no learned route any more.
func (p *ribProducer) forget(prefix netip.Prefix) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := bgpRouteKey(prefix)
	if _, held := p.learned[key]; !held {
		return
	}
	delete(p.learned, key)
	p.changedLocked(key)
}

func (p *ribProducer) changedLocked(key rib.RouteKey) {
	p.changed[key] = struct{}{}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// setMissing records what the feed says of one route.
func (p *ribProducer) setMissing(key rib.RouteKey, missing bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if missing {
		p.missing[key] = struct{}{}
		return
	}
	delete(p.missing, key)
}

// clearMissing forgets what an earlier feed said.
func (p *ribProducer) clearMissing() {
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.missing)
}

// retryMissing marks the learned routes that are not installed as changed, so
// that they are sent again.
func (p *ribProducer) retryMissing() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for key := range p.missing {
		if _, held := p.learned[key]; held {
			p.changedLocked(key)
		}
	}
}

// takeAll returns every learned route; nothing counts as changed after it.
func (p *ribProducer) takeAll() []rib.Route {
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.changed)
	return slices.SortedFunc(maps.Values(p.learned), func(a, b rib.Route) int {
		return comparePrefixes(a.Prefix, b.Prefix)
	})
}

// takeChanged returns the changed routes and the keys of those that are gone.
func (p *ribProducer) takeChanged() (routes []rib.Route, gone []rib.RouteKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, key := range sortedRouteKeys(p.changed) {
		if route, held := p.learned[key]; held {
			routes = append(routes, route)
			continue
		}
		gone = append(gone, key)
	}
	clear(p.changed)
	return routes, gone
}

func sortedRouteKeys(set map[rib.RouteKey]struct{}) []rib.RouteKey {
	return slices.SortedFunc(maps.Keys(set), func(a, b rib.RouteKey) int {
		return comparePrefixes(a.Prefix, b.Prefix)
	})
}

func comparePrefixes(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// run keeps a session with the route owner until ctx ends. A session that
// fails is opened again, and the whole set is sent on the new one.
func (p *ribProducer) run(ctx context.Context) {
	wait := routeOwnerRetry
	for {
		synced, err := p.session(ctx)
		if ctx.Err() != nil {
			return
		}
		if synced {
			wait = routeOwnerRetry
		}
		if synced || wait == routeOwnerRetry {
			p.logger.Warn("bgp: the route owner is away; what is advertised stays and nothing new is advertised",
				slog.Any("error", err))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, routeOwnerRetryMax)
	}
}

// session registers, sends every learned route and the end of the
// synchronisation, and then sends each change while it follows the feed. It
// reports whether the owner took the whole set, and why the session ended.
func (p *ribProducer) session(ctx context.Context) (synced bool, err error) {
	if _, err := p.owner.WaitSession(ctx, 0); err != nil {
		return false, err
	}
	if err := p.owner.Register(ctx); err != nil {
		return false, err
	}
	// Everything the owner held before is stale now, and EndOfSync removes
	// what is not sent here again.
	routes := p.takeAll()
	if err := p.add(ctx, routes); err != nil {
		return false, err
	}
	if err := p.owner.EndOfSync(ctx); err != nil {
		return false, err
	}
	clear(p.sent)
	for _, route := range routes {
		p.sent[bgpRouteKey(route.Prefix)] = struct{}{}
	}

	ctx, cancel := context.WithCancel(ctx)
	ended := make(chan error, 1)
	go func() { ended <- p.follow(ctx) }()
	retry := time.NewTicker(routeMissingRetry)
	defer retry.Stop()
	for {
		select {
		case <-retry.C:
			p.retryMissing()
		case err := <-ended:
			cancel()
			return true, err
		case <-p.wake:
			if err := p.sendChanged(ctx); err != nil {
				cancel()
				<-ended
				return true, err
			}
		}
	}
}

// add sends routes in batches. The owner says through the feed which of them
// it installed, and retryMissing sends the others again.
func (p *ribProducer) add(ctx context.Context, routes []rib.Route) error {
	for batch := range slices.Chunk(routes, routeBatch) {
		for _, route := range batch {
			p.sent[bgpRouteKey(route.Prefix)] = struct{}{}
		}
		if _, err := p.owner.AddRoutes(ctx, batch, nil); err != nil {
			return err
		}
	}
	return nil
}

func (p *ribProducer) withdraw(ctx context.Context, keys []rib.RouteKey) error {
	for batch := range slices.Chunk(keys, routeBatch) {
		if err := p.owner.WithdrawRoutes(ctx, batch, nil); err != nil {
			return err
		}
		for _, key := range batch {
			delete(p.sent, key)
		}
	}
	return nil
}

func (p *ribProducer) sendChanged(ctx context.Context) error {
	routes, gone := p.takeChanged()
	if err := p.add(ctx, routes); err != nil {
		return err
	}
	return p.withdraw(ctx, gone)
}

// withdrawAll removes the speaker's routes at a planned stop, after run has
// returned.
func (p *ribProducer) withdrawAll(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, routeOwnerPatience)
	defer cancel()
	return p.withdraw(ctx, sortedRouteKeys(p.sent))
}

// follow reads the feed, and opens it again whenever it ends. A feed that ends
// before its first message means that the session is gone, and follow returns.
func (p *ribProducer) follow(ctx context.Context) error {
	for {
		read, err := p.readFeed(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !read {
			return err
		}
		p.logger.Info("bgp: the feed of installed routes ended; opening it again", slog.Any("error", err))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(routeOwnerRetry):
		}
	}
}

// readFeed hands one feed to the gate until it ends, and reports whether it
// had a message. The snapshot is collected aside and replaces the gate's set
// once it is complete, so the earlier set holds until then.
func (p *ribProducer) readFeed(ctx context.Context) (read bool, err error) {
	p.clearMissing()
	want := uint64(1)
	snapshot := make(map[netip.Prefix]struct{})
	complete := false
	err = p.owner.WatchInstalled(ctx, func(event rib.FeedEvent) error {
		if event.Sequence != want {
			return ErrRouteFeedGap{Want: want, Got: event.Sequence}
		}
		want++
		switch {
		case event.SnapshotEnd:
			p.gate.replace(snapshot)
			snapshot, complete = nil, true
		case event.Route != nil && event.Route.Route.Table == rib.MainTable:
			prefix := event.Route.Route.Prefix
			p.setMissing(bgpRouteKey(prefix), !event.Route.Installed)
			switch {
			case complete:
				p.gate.set(prefix, event.Route.Installed)
			case event.Route.Installed:
				snapshot[prefix] = struct{}{}
			}
		case event.Removed != nil && event.Removed.Table == rib.MainTable:
			p.setMissing(*event.Removed, false)
			if complete {
				p.gate.set(event.Removed.Prefix, false)
			}
		}
		return nil
	})
	return want > 1, err
}

// learnPaths hands every change of a best path to p until events closes. The
// best paths are those the import policy accepted.
func (s *Speaker) learnPaths(events <-chan *Event, p *ribProducer) {
	for event := range events {
		if event.Path == nil || !event.Path.Prefix.IsValid() {
			continue
		}
		prefix := event.Path.Prefix.Masked()
		if event.Type == EventPathReceived {
			if route, ok := s.learnedRoute(event.Path); ok {
				p.learn(route)
				continue
			}
		}
		p.forget(prefix)
	}
}

// learnedRoute returns the kernel route of a best path. It reports false for a
// path the speaker originates itself, and for one whose next hop the kernel
// cannot use.
func (s *Speaker) learnedRoute(path *Path) (rib.Route, bool) {
	if !path.SourceID.IsValid() {
		return rib.Route{}, false
	}
	internal, known := s.internalPeer(path.SourceID)
	if !known {
		// The peer was deleted, and the withdrawal of its paths follows.
		return rib.Route{}, false
	}
	prefix, gateway := path.Prefix.Masked(), path.NextHop.Unmap()
	hop := rib.NextHop{Gateway: gateway.WithZone("")}
	if gateway.IsLinkLocalUnicast() {
		// Such an address means something on one link only: the one the
		// session runs over.
		hop.Interface = path.SourceID.Zone()
	}
	if !gateway.IsValid() || gateway.IsUnspecified() || gateway.IsMulticast() ||
		gateway.Is4() != prefix.Addr().Is4() || prefix.Addr().Is4In6() ||
		gateway.IsLinkLocalUnicast() && hop.Interface == "" {
		s.logger.Warn("bgp: a learned route has no next hop the kernel can use",
			slog.String("prefix", prefix.String()), slog.String("next_hop", path.NextHop.String()),
			slog.String("peer", path.SourceID.String()))
		return rib.Route{}, false
	}
	return rib.Route{Table: rib.MainTable, Prefix: prefix, NextHops: []rib.NextHop{hop}, Internal: internal}, true
}

// internalPeer reports whether the neighbor with addr is in the speaker's own
// autonomous system, and whether there is such a neighbor.
func (s *Speaker) internalPeer(addr netip.Addr) (internal, known bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.config.Neighbors {
		if s.config.Neighbors[i].Address == addr {
			return s.config.Neighbors[i].ASN == s.config.ASN, true
		}
	}
	return false, false
}

// routeWork is what a speaker with a route owner runs beside GoBGP.
type routeWork struct {
	producer *ribProducer
	cancel   context.CancelFunc
	running  sync.WaitGroup
}

// startRouteWork starts the producer and the export gate. The caller has
// installed the gate's policies and marked the speaker started.
func (s *Speaker) startRouteWork() (*routeWork, error) {
	ctx, cancel := context.WithCancel(context.Background())
	events, err := s.WatchEvent(ctx, WithPathChanges(), WithFamilies(AFamilyIPv4Unicast, AFamilyIPv6Unicast))
	if err != nil {
		cancel()
		return nil, err
	}
	gate := newExportGate(s.logger)
	w := &routeWork{producer: newRibProducer(s.routeOwner, gate, s.logger), cancel: cancel}
	w.running.Go(func() { s.learnPaths(events, w.producer) })
	w.running.Go(func() { w.producer.run(ctx) })
	w.running.Go(func() { gate.run(ctx, s.applyInstalled) })
	return w, nil
}

// stop ends the producer and the gate and waits for them.
func (w *routeWork) stop() {
	w.cancel()
	w.running.Wait()
}
