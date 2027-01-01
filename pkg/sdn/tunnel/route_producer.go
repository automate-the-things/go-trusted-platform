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
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

const (
	// routeOwnerPatience bounds how long one call waits for a route owner
	// that is away, for example while its process restarts.
	routeOwnerPatience = 10 * time.Second
	// routeOwnerRetry is the pause between two attempts of one call.
	routeOwnerRetry = 100 * time.Millisecond
	// routeOwnerCheck is how often the producer looks for work it still owes
	// the route owner.
	routeOwnerCheck = 5 * time.Second
)

// ErrRouteOwnerUnavailable is returned when the route owner could not be
// reached. A RouteOwner wraps it around every failure that a later attempt
// can clear.
var ErrRouteOwnerUnavailable = errors.New("the route owner is unavailable")

// ErrRouteNotInstalled is returned when the route owner accepted a route but
// did not install it.
type ErrRouteNotInstalled struct {
	Route  rib.Route
	Reason string
}

func (e *ErrRouteNotInstalled) Error() string {
	return "route " + e.Route.Prefix.String() + " is not installed: " + e.Reason
}

// RouteOwner is the owner of the kernel's routes and rules as one producer
// sees it. The owner knows the producer from the way it is reached, so no
// call names one.
type RouteOwner interface {
	// WaitSession waits for a session numbered above after and returns its
	// number. The owner forgets the producer's registration with its session.
	WaitSession(ctx context.Context, after uint64) (uint64, error)
	// Register announces the producer on the current session.
	Register(ctx context.Context) error
	// SyncRoutes replaces the producer's whole set of one table and returns
	// the routes of the set that are not installed.
	SyncRoutes(ctx context.Context, table int, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error)
	// AddRoutes adds routes and rules and returns the routes that are not
	// installed.
	AddRoutes(ctx context.Context, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error)
	// WithdrawRoutes removes routes and rules of the producer.
	WithdrawRoutes(ctx context.Context, keys []rib.RouteKey, rules []rib.Rule) error
	// EndOfSync says that the producer has sent its whole set.
	EndOfSync(ctx context.Context) error
}

// plannedStop is implemented by a RouteOwner that can be told of a planned
// stop. It then removes everything it has from the producer.
type plannedStop interface {
	Stopped(ctx context.Context) error
}

// routeSet is a set of routes and rules.
type routeSet struct {
	routes map[rib.RouteKey]rib.Route
	rules  map[rib.Rule]struct{}
}

func newRouteSet(routes []rib.Route, rules []rib.Rule) routeSet {
	set := routeSet{
		routes: make(map[rib.RouteKey]rib.Route, len(routes)),
		rules:  make(map[rib.Rule]struct{}, len(rules)),
	}
	for _, route := range routes {
		set.routes[routeKey(route)] = route
	}
	for _, rule := range rules {
		set.rules[rule] = struct{}{}
	}
	return set
}

func (s routeSet) empty() bool { return len(s.routes) == 0 && len(s.rules) == 0 }

func (s routeSet) merge(other routeSet) {
	maps.Copy(s.routes, other.routes)
	maps.Copy(s.rules, other.rules)
}

// without returns what s has and other has not, or has with another next hop.
func (s routeSet) without(other routeSet) routeSet {
	out := newRouteSet(nil, nil)
	for key, route := range s.routes {
		if held, ok := other.routes[key]; !ok || !routesEqual(held, route) {
			out.routes[key] = route
		}
	}
	for rule := range s.rules {
		if _, ok := other.rules[rule]; !ok {
			out.rules[rule] = struct{}{}
		}
	}
	return out
}

// table returns the part of s that belongs to one table.
func (s routeSet) table(table int) routeSet {
	out := newRouteSet(nil, nil)
	for key, route := range s.routes {
		if key.Table == table {
			out.routes[key] = route
		}
	}
	for rule := range s.rules {
		if rule.Table == table {
			out.rules[rule] = struct{}{}
		}
	}
	return out
}

func (s routeSet) tables() []int {
	seen := make(map[int]struct{})
	for key := range s.routes {
		seen[key.Table] = struct{}{}
	}
	for rule := range s.rules {
		seen[rule.Table] = struct{}{}
	}
	return slices.Sorted(maps.Keys(seen))
}

func (s routeSet) sortedKeys() []rib.RouteKey {
	return slices.SortedFunc(maps.Keys(s.routes), func(a, b rib.RouteKey) int {
		return cmp.Or(cmp.Compare(a.Table, b.Table), comparePrefix(a.Prefix, b.Prefix))
	})
}

func (s routeSet) sortedRoutes() []rib.Route {
	out := make([]rib.Route, 0, len(s.routes))
	for _, key := range s.sortedKeys() {
		out = append(out, s.routes[key])
	}
	return out
}

func (s routeSet) sortedRules() []rib.Rule {
	return slices.SortedFunc(maps.Keys(s.rules), func(a, b rib.Rule) int {
		return cmp.Or(cmp.Compare(a.Table, b.Table), cmp.Compare(a.Priority, b.Priority),
			comparePrefix(a.Src, b.Src), comparePrefix(a.Dst, b.Dst))
	})
}

func comparePrefix(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

func routeKey(route rib.Route) rib.RouteKey {
	return rib.RouteKey{Table: route.Table, Prefix: route.Prefix}
}

func routesEqual(a, b rib.Route) bool {
	return a.Table == b.Table && a.Prefix == b.Prefix && a.Internal == b.Internal && slices.Equal(a.NextHops, b.NextHops)
}

// routeHolder names who needs a part of the set: an uplink, or one tunnel that
// is bound to it.
type routeHolder struct{ uplink, tunnel string }

func compareHolder(a, b routeHolder) int {
	return cmp.Or(cmp.Compare(a.uplink, b.uplink), cmp.Compare(a.tunnel, b.tunnel))
}

// routeProducer keeps the routes and rules of the tunnels and hands them to
// the route owner. Every part of the set belongs to a holder, so a rule that
// two holders need stays until both have dropped it.
//
// The producer registers on each new session of the route owner and sends its
// set again. Until EndOfSync it only adds and withdraws what it holds itself:
// the routes an earlier process left are still in use then and stay.
type routeProducer struct {
	owner  RouteOwner
	logger *slog.Logger
	// follow makes the producer watch the owner's sessions.
	follow                 bool
	patience, retry, check time.Duration

	// mu guards the set and its state. A call of an uplink takes it with
	// lock, which ends a resend of the background that holds it.
	mu   chanMutex
	held map[routeHolder]routeSet
	// sent is everything the owner may have from this producer.
	sent    routeSet
	missing []rib.RouteStatus
	session uint64
	// owed says that the owner does not surely have the current set.
	owed     bool
	complete bool
	stop     context.CancelFunc
	stopped  chan struct{}

	// callMu guards the two fields below it.
	callMu sync.Mutex
	// calls counts the uplink calls that wait for mu.
	calls int
	// interrupt ends the resend that holds mu, or is nil.
	interrupt context.CancelFunc

	// openKernel opens a reader of the network namespace of the calling thread.
	openKernel func() (kernelReader, error)

	faultMu sync.Mutex
	// fault is what the route owner did not take or install.
	fault error
	// lost is what the owner installed and the kernel no longer has.
	lost error
}

// kernelReader reads the routes and rules of one network namespace. The
// methods are those of netlinkOps; *vnl.Handle implements it.
type kernelReader interface {
	RuleList(family int) ([]vnl.Rule, error)
	RouteListFiltered(family int, filter *vnl.Route, mask uint64) ([]vnl.Route, error)
	Close()
}

func openKernelReader() (kernelReader, error) {
	handle, err := vnl.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open a netlink socket: %w", err)
	}
	return handle, nil
}

// chanMutex is a mutex whose waiters block on a channel, which a clock of
// testing/synctest does not wait for.
type chanMutex chan struct{}

func (m chanMutex) Lock()   { m <- struct{}{} }
func (m chanMutex) Unlock() { <-m }

// newRouteProducer creates a producer that hands its set to owner.
func newRouteProducer(logger *slog.Logger, owner RouteOwner) *routeProducer {
	return &routeProducer{
		owner: owner, logger: logger, follow: true,
		patience: routeOwnerPatience, retry: routeOwnerRetry, check: routeOwnerCheck,
		mu: make(chanMutex, 1), held: make(map[routeHolder]routeSet), sent: newRouteSet(nil, nil),
		openKernel: openKernelReader,
	}
}

// lock takes mu for the call of an uplink. A resend in the background may wait
// for the route owner longer than the caller has, so it is ended: the call
// sends what the resend still owed.
func (p *routeProducer) lock() {
	p.callMu.Lock()
	p.calls++
	if p.interrupt != nil {
		p.interrupt()
	}
	p.callMu.Unlock()
	p.mu.Lock()
	p.callMu.Lock()
	p.calls--
	p.callMu.Unlock()
}

// interruptible returns a context for a resend, which a call of an uplink ends,
// and a function that releases it. The context has ended already when a call
// waits. The caller holds mu.
func (p *routeProducer) interruptible(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	p.callMu.Lock()
	defer p.callMu.Unlock()
	if p.calls > 0 {
		cancel()
	}
	p.interrupt = cancel
	return ctx, func() {
		p.callMu.Lock()
		p.interrupt = nil
		p.callMu.Unlock()
		cancel()
	}
}

// Set makes routes and rules the whole part of one holder. When the route
// owner refuses the part or does not install a route of it, the holder keeps
// what it had before and the reason is returned.
func (p *routeProducer) Set(ctx context.Context, holder routeHolder, routes []rib.Route, rules []rib.Rule) error {
	p.lock()
	defer p.mu.Unlock()
	if p.complete {
		p.followLocked()
	}

	before, had := p.held[holder]
	part := newRouteSet(routes, rules)
	p.held[holder] = part
	err := p.applyLocked(ctx)
	if err == nil {
		err = notInstalled(p.missing, part)
	}
	if err == nil {
		return nil
	}
	if had {
		p.held[holder] = before
	} else {
		delete(p.held, holder)
	}
	if ownerAway(err) {
		// The owner gets the restored set when it is back.
		p.owed = true
		p.followLocked()
		return err
	}
	return errors.Join(err, p.applyLocked(ctx))
}

// Drop withdraws the parts of the holders. A part that could not be withdrawn
// is no longer held: the producer still owes the owner its removal, and a
// second Drop tries it again.
func (p *routeProducer) Drop(ctx context.Context, holders ...routeHolder) error {
	p.lock()
	defer p.mu.Unlock()
	for _, holder := range holders {
		delete(p.held, holder)
	}
	return p.applyLocked(ctx)
}

// EndOfSync tells the route owner that the set is whole. The owner then
// removes what an earlier process left and this one does not hold. From then
// on the producer follows the owner's sessions. When it fails before the set
// was ever whole, no goroutine of the producer is left: the caller may give
// the producer up without a Close, which would withdraw the routes.
func (p *routeProducer) EndOfSync(ctx context.Context) error {
	err := p.endOfSync(ctx)
	if err != nil {
		p.lock()
		complete := p.complete
		p.mu.Unlock()
		if !complete {
			p.unfollow()
		}
	}
	return err
}

func (p *routeProducer) endOfSync(ctx context.Context) error {
	p.lock()
	defer p.mu.Unlock()
	before := p.complete
	p.complete, p.owed = true, true
	err := p.applyLocked(ctx)
	if err == nil {
		err = notInstalled(p.missing, p.wantedLocked())
	}
	if err != nil {
		p.complete = before
		return err
	}
	p.followLocked()
	return nil
}

// unfollow ends the goroutine that followLocked started and waits for its end.
func (p *routeProducer) unfollow() {
	p.lock()
	stop, stopped := p.stop, p.stopped
	p.stop, p.stopped = nil, nil
	p.mu.Unlock()
	if stop != nil {
		stop()
		<-stopped
	}
}

// Err returns why the route owner or the kernel does not have the whole set,
// or nil.
func (p *routeProducer) Err() error {
	p.faultMu.Lock()
	defer p.faultMu.Unlock()
	return errors.Join(p.fault, p.lost)
}

// Close withdraws everything the producer holds. What the route owner did not
// confirm stays outstanding, and a second Close tries it again. The producer
// can be used again afterwards.
func (p *routeProducer) Close(ctx context.Context) error {
	p.unfollow()
	p.lock()
	defer p.mu.Unlock()
	p.held = make(map[routeHolder]routeSet)
	var err error
	if owner, ok := p.owner.(plannedStop); ok && p.complete {
		err = owner.Stopped(ctx)
	} else if !p.sent.empty() {
		err = p.applyLocked(ctx)
	}
	if err != nil {
		p.owed = true
		p.setFault(err)
		return err
	}
	p.sent, p.missing = newRouteSet(nil, nil), nil
	p.session, p.owed = 0, false
	p.complete = p.complete && !p.follow
	p.setFault(nil)
	p.setLost(nil)
	return nil
}

func (p *routeProducer) wantedLocked() routeSet {
	want := newRouteSet(nil, nil)
	for _, holder := range slices.SortedFunc(maps.Keys(p.held), compareHolder) {
		want.merge(p.held[holder])
	}
	return want
}

// applyLocked brings the route owner to the held set. It waits a bounded time
// for an owner that is away.
func (p *routeProducer) applyLocked(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.patience)
	defer cancel()
	var last error
	for {
		err := p.applyOnceLocked(ctx)
		if err == nil || !ownerAway(err) {
			p.setFault(errors.Join(err, notInstalled(p.missing, p.wantedLocked())))
			return err
		}
		if last == nil || ctx.Err() == nil {
			last = err
		}
		select {
		case <-ctx.Done():
			p.setFault(last)
			return last
		case <-time.After(p.retry):
		}
	}
}

func (p *routeProducer) applyOnceLocked(ctx context.Context) error {
	want := p.wantedLocked()
	step := p.changeLocked
	if p.owed || p.session == 0 {
		step = p.syncLocked
	}
	if err := step(ctx, want); err != nil {
		p.owed = true
		return err
	}
	p.sent, p.owed = want, false
	p.missing = slices.DeleteFunc(p.missing, func(status rib.RouteStatus) bool {
		_, held := want.routes[routeKey(status.Route)]
		return !held
	})
	return nil
}

// changeLocked sends the difference to what the owner has.
func (p *routeProducer) changeLocked(ctx context.Context, want routeSet) error {
	added, gone := want.without(p.sent), p.sent.without(want)
	p.sent.merge(want)
	if err := p.addLocked(ctx, added); err != nil {
		return err
	}
	return p.withdrawLocked(ctx, gone, want)
}

// syncLocked registers on the current session and sends the whole set.
func (p *routeProducer) syncLocked(ctx context.Context, want routeSet) error {
	session, err := p.owner.WaitSession(ctx, 0)
	if err != nil {
		return errors.Join(ErrRouteOwnerUnavailable, err)
	}
	if err := p.owner.Register(ctx); err != nil {
		return err
	}
	p.missing = nil
	gone := p.sent.without(want)
	p.sent.merge(want)
	if !p.complete {
		if err := p.addLocked(ctx, want); err != nil {
			return err
		}
		if err := p.withdrawLocked(ctx, gone, want); err != nil {
			return err
		}
		p.session = session
		return nil
	}
	for _, table := range p.sent.tables() {
		part := want.table(table)
		missing, err := p.owner.SyncRoutes(ctx, table, part.sortedRoutes(), part.sortedRules())
		if err != nil {
			return err
		}
		p.missing = append(p.missing, missing...)
	}
	if err := p.owner.EndOfSync(ctx); err != nil {
		return err
	}
	p.session = session
	return nil
}

func (p *routeProducer) addLocked(ctx context.Context, set routeSet) error {
	if set.empty() {
		return nil
	}
	missing, err := p.owner.AddRoutes(ctx, set.sortedRoutes(), set.sortedRules())
	if err != nil {
		return err
	}
	p.missing = append(p.missing, missing...)
	return nil
}

// withdrawLocked withdraws gone, except the prefixes that want still has with
// another next hop: adding those replaced them.
func (p *routeProducer) withdrawLocked(ctx context.Context, gone, want routeSet) error {
	for key := range want.routes {
		delete(gone.routes, key)
	}
	if gone.empty() {
		return nil
	}
	return p.owner.WithdrawRoutes(ctx, gone.sortedKeys(), gone.sortedRules())
}

// followLocked starts the goroutine that sends the set again when the route
// owner has a new session, or when the owner or the kernel lacks a part of the
// set. The kernel is read in the network namespace of the caller, which is the
// one it configures; the goroutine itself can run on a thread of another one.
func (p *routeProducer) followLocked() {
	if !p.follow || p.stop != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	p.stop, p.stopped = cancel, stopped
	kernel, err := p.openKernel()
	if err != nil {
		p.logger.Warn("the tunnel routes are not compared with the kernel", slog.Any("error", err))
	}
	go func() {
		defer close(stopped)
		if kernel != nil {
			defer kernel.Close()
		}
		for ctx.Err() == nil {
			p.followOnce(ctx, kernel)
		}
	}()
}

func (p *routeProducer) followOnce(ctx context.Context, kernel kernelReader) {
	p.mu.Lock()
	session, due := p.session, p.owed || len(p.missing) > 0
	p.mu.Unlock()
	if !due {
		wait, cancel := context.WithTimeout(ctx, p.check)
		defer cancel()
		if _, err := p.owner.WaitSession(wait, session); err != nil {
			// No new session within the interval, or an owner that cannot be
			// waited for: either way the next look comes at its end. The
			// installed state of the owner is what it wrote, so only the
			// kernel shows a route that something else removed.
			<-wait.Done()
			if ctx.Err() == nil && kernel != nil {
				p.restoreLost(ctx, kernel)
			}
			return
		}
	}

	healthy := p.Err() == nil
	if !p.resend(ctx, session, due) {
		return
	}
	fault := p.Err()
	if fault == nil || ctx.Err() != nil {
		return
	}
	if healthy {
		p.logger.Warn("the route owner does not have every tunnel route", slog.Any("error", fault))
	}
	select {
	case <-ctx.Done():
	case <-time.After(p.check):
	}
}

// resend sends the whole set again, unless a call of an uplink has already
// done it on a session newer than the one the caller looked at. The outcome is
// left in Err. It reports false when a call of an uplink ended it: that call
// sends the set.
func (p *routeProducer) resend(ctx context.Context, session uint64, due bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, release := p.interruptible(ctx)
	defer release()
	if ctx.Err() != nil {
		return false
	}
	if !due && p.session > session {
		return true
	}
	p.owed = true
	err := p.applyLocked(ctx)
	if err == nil {
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	p.logger.Debug("sending the tunnel routes again failed", slog.Any("error", err))
	return true
}

// restoreLost compares the kernel with what the route owner installed. What the
// kernel has lost is reported by Err and sent again, until a comparison finds
// it. A kernel that cannot be read changes nothing.
func (p *routeProducer) restoreLost(ctx context.Context, kernel kernelReader) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.owed || p.session == 0 {
		return
	}
	lost, err := p.lostLocked(kernel)
	if err != nil {
		p.logger.Warn("comparing the tunnel routes with the kernel failed", slog.Any("error", err))
		return
	}
	if lost.empty() {
		p.setLost(nil)
		return
	}
	if p.setLost(lost.lostError()) {
		p.logger.Warn("the kernel lost tunnel routes; sending them again", slog.Any("error", lost.lostError()))
	}

	ctx, release := p.interruptible(ctx)
	defer release()
	// The owner does not write a rule it believes to be in the kernel, so it
	// has to forget the rule first.
	p.owed = true
	if len(lost.rules) > 0 {
		if err := p.owner.WithdrawRoutes(ctx, nil, lost.sortedRules()); err != nil {
			p.logger.Debug("withdrawing the lost tunnel rules failed", slog.Any("error", err))
		}
	}
	if err := p.applyLocked(ctx); err != nil {
		return
	}
	if lost, err = p.lostLocked(kernel); err == nil {
		p.setLost(lost.lostError())
	}
}

// lostLocked returns what the owner has installed and the kernel does not have.
// A route the owner names as not installed is reported already.
func (p *routeProducer) lostLocked(kernel kernelReader) (routeSet, error) {
	lost := newRouteSet(nil, nil)
	lost.merge(p.sent)
	for _, status := range p.missing {
		delete(lost.routes, routeKey(status.Route))
	}
	var rules []vnl.Rule
	for _, fam := range []int{vnl.FAMILY_V4, vnl.FAMILY_V6} {
		if len(lost.rules) > 0 {
			found, err := kernel.RuleList(fam)
			if err != nil {
				return routeSet{}, fmt.Errorf("list rules: %w", err)
			}
			rules = append(rules, found...)
		}
		for _, table := range lost.tables() {
			found, err := kernel.RouteListFiltered(fam, &vnl.Route{Table: table}, vnl.RT_FILTER_TABLE)
			if err != nil {
				return routeSet{}, fmt.Errorf("list the routes of table %d: %w", table, err)
			}
			maps.DeleteFunc(lost.routes, func(key rib.RouteKey, route rib.Route) bool {
				return key.Table == table && family(key.Prefix.Addr().AsSlice()) == fam && routeInstalled(found, route)
			})
		}
	}
	maps.DeleteFunc(lost.rules, func(rule rib.Rule, _ struct{}) bool {
		return ruleInstalled(rules, kernelRule(rule))
	})
	return lost, nil
}

// routeInstalled says whether existing, the routes of one table and family,
// has want with each of its gateways.
func routeInstalled(existing []vnl.Route, want rib.Route) bool {
	return slices.ContainsFunc(existing, func(route vnl.Route) bool {
		// The kernel names no destination for a default route.
		if route.Dst == nil && want.Prefix.Bits() != 0 || route.Dst != nil && !ipnetEqual(route.Dst, ipNet(want.Prefix)) {
			return false
		}
		for _, hop := range want.NextHops {
			gateway := net.IP(hop.Gateway.AsSlice())
			if !route.Gw.Equal(gateway) && !slices.ContainsFunc(route.MultiPath, func(path *vnl.NexthopInfo) bool { return path.Gw.Equal(gateway) }) {
				return false
			}
		}
		return true
	})
}

// lostError names every route and rule of a set the kernel has lost. It is nil
// for an empty set.
func (s routeSet) lostError() error {
	var errs []error
	for _, route := range s.sortedRoutes() {
		errs = append(errs, &ErrRouteNotInstalled{Route: route, Reason: "it was removed from the kernel"})
	}
	for _, rule := range s.sortedRules() {
		errs = append(errs, fmt.Errorf("the rule of priority %d from %s for table %d was removed from the kernel", rule.Priority, rule.Src, rule.Table))
	}
	return errors.Join(errs...)
}

// setLost records what the kernel has lost and reports whether nothing was
// lost before.
func (p *routeProducer) setLost(err error) bool {
	p.faultMu.Lock()
	defer p.faultMu.Unlock()
	first := p.lost == nil
	p.lost = err
	return first
}

func (p *routeProducer) setFault(err error) {
	p.faultMu.Lock()
	defer p.faultMu.Unlock()
	p.fault = err
}

// ownerAway says that a later attempt can succeed: the owner cannot be
// reached, or it has lost the registration.
func ownerAway(err error) bool {
	var unregistered *rib.ErrNotRegistered
	return errors.Is(err, ErrRouteOwnerUnavailable) || errors.Is(err, rib.ErrNotStarted) || errors.As(err, &unregistered)
}

// notInstalled returns an error for each missing route that belongs to set.
func notInstalled(missing []rib.RouteStatus, set routeSet) error {
	var errs []error
	for _, status := range missing {
		if _, ok := set.routes[routeKey(status.Route)]; !ok {
			continue
		}
		reason := strings.TrimSpace(status.Reason)
		if reason == "" {
			reason = "no reason given"
		}
		errs = append(errs, &ErrRouteNotInstalled{Route: status.Route, Reason: reason})
	}
	return errors.Join(errs...)
}
