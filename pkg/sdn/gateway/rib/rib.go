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

// Package rib owns the kernel's routes and rules for the gateway. Producers
// hand it their routes; for each table and prefix it installs the one with the
// lowest administrative distance. It parses nothing from the network, and it
// touches only routes and rules that carry a producer's protocol number.
package rib

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// MainTable is the kernel's main routing table, the only one BGP writes to.
const MainTable = unix.RT_TABLE_MAIN

// maxRulePriority is the highest priority a producer's rule may have: the
// kernel's own rules for the main and default tables follow it.
const maxRulePriority = 32765

// dumpAttempts bounds the reads of a table that changes while it is read.
const dumpAttempts = 5

// retryInterval is the time between two attempts at a delete or a write of
// the record that failed. No wait for a deadline is longer either: the timer
// stands still while the machine is suspended, and the deadlines do not.
const retryInterval = 10 * time.Second

// NextHop is one next hop: a gateway, an interface, or both.
type NextHop struct {
	Gateway   netip.Addr
	Interface string
}

// Route is one route of a producer. The prefix names the address family.
type Route struct {
	Table    int
	Prefix   netip.Prefix
	NextHops []NextHop
	// Internal marks a BGP route of an internal peer.
	Internal bool
	// Advertised says that the producer advertises the prefix to a peer while
	// the route is installed.
	Advertised bool
}

// Rule sends traffic from Src, and to Dst when it is set, to Table.
type Rule struct {
	Priority int
	Table    int
	Src      netip.Prefix
	Dst      netip.Prefix
}

// RouteKey names a producer's route.
type RouteKey struct {
	Table  int
	Prefix netip.Prefix
}

// RouteStatus is one route rib holds and whether the kernel has it.
type RouteStatus struct {
	Producer  Producer
	Route     Route
	Installed bool
	// Stale marks a route its producer has not sent since it registered.
	Stale bool
	// Reason says why the route is not installed.
	Reason string
}

// netlinkOps is the part of netlink rib uses; tests replace it.
type netlinkOps interface {
	RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error)
	RouteAdd(route *netlink.Route) error
	RouteReplace(route *netlink.Route) error
	RouteDel(route *netlink.Route) error
	RuleList(family int) ([]netlink.Rule, error)
	RuleAdd(rule *netlink.Rule) error
	RuleDel(rule *netlink.Rule) error
	LinkByName(name string) (netlink.Link, error)
	LinkByIndex(index int) (netlink.Link, error)
	// watch subscribes to the kernel's notifications.
	watch() (kernelWatch, error)
}

type entry struct {
	route  Route
	stale  bool
	reason string
	// lost: the kernel dropped the route after rib installed it. rib does not
	// put it back against whoever removed it; the producer does, by sending
	// it again.
	lost bool
}

type ruleKey struct {
	producer Producer
	rule     Rule
}

type kernelKey struct {
	RouteKey
	metric int
}

// RIB is the route owner. It is safe for concurrent use.
type RIB struct {
	nl         netlinkOps
	clock      clock
	logger     *slog.Logger
	configured map[Producer]ProducerConfig

	mu      sync.Mutex
	started bool
	record  *record
	// stopTimer stops the wait for the next deadline; nil when none is due.
	stopTimer  func()
	registered map[Producer]bool
	routes     map[RouteKey]map[Producer]*entry
	// installed is what rib has in the kernel for a key, by metric. More
	// than one is there only while the best route changes, or after a
	// failed delete.
	installed map[RouteKey]map[int]Producer
	// rules maps a producer's rule to whether it is stale.
	rules map[ruleKey]bool

	// notifications is the running watch of the kernel, read by watchers.
	notifications kernelWatch
	watchers      sync.WaitGroup
	// suspected: a notification read since the queue was last empty could
	// mean a lost route, and with linkSuspected a link that took it.
	suspected, linkSuspected bool
	// ownPuts and ownDeletes are the writes of rib whose notifications may
	// still wait. The queue once empty, there are none.
	ownPuts    map[ownWrite]struct{}
	ownDeletes map[ownWrite]int
	// uncompared: a comparison with the kernel's routes is due at compareAt,
	// and a second one after it if compareAgain is set.
	uncompared, compareAgain bool
	compareAt                time.Duration

	feeds     map[*feed]struct{}
	feedBound int
	// touched are the routes that may have changed since the last publish.
	touched map[RouteKey]struct{}

	// originated are the prefixes each producer in sync originates itself;
	// one that did not name them is absent.
	originated map[Producer][]netip.Prefix
	// changedAt is when a route behind an advertised prefix of a producer in
	// sync last changed without its doing.
	changedAt map[Producer]map[Family]time.Duration
	evidence  map[Producer]*evidence
}

// Config is what a route owner starts from.
type Config struct {
	Producers []ProducerConfig
	// RecordPath is the retention record's file, in rib's runtime directory.
	// An empty one keeps the record in memory, for this process only.
	RecordPath string
	Logger     *slog.Logger
}

// ProducerConfig is a configured producer and the bounds of its deadlines. A
// bound that is zero takes its default.
type ProducerConfig struct {
	Producer Producer
	// RestartTime is how long a lost producer has to register again.
	RestartTime time.Duration
	// SelectionDeferral and SelectionAllowance add up to how long it then
	// has to end its sync.
	SelectionDeferral  time.Duration
	SelectionAllowance time.Duration
}

func (c ProducerConfig) convergence() time.Duration {
	return c.SelectionDeferral + c.SelectionAllowance
}

// New returns a route owner for the configured producers.
func New(cfg Config) (*RIB, error) {
	clk, err := newBootClock()
	if err != nil {
		return nil, err
	}
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, &ErrKernel{Operation: "open", Subject: "route netlink", Cause: err}
	}
	r, err := newRIB(cfg, kernelHandle{handle}, clk)
	if err != nil {
		handle.Close()
		return nil, err
	}
	return r, nil
}

func newRIB(cfg Config, nl netlinkOps, clk clock) (*RIB, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	configured := make(map[Producer]ProducerConfig, len(cfg.Producers))
	for _, p := range cfg.Producers {
		if p.Producer.protocol() == 0 {
			return nil, &ErrUnknownProducer{Producer: p.Producer}
		}
		p.RestartTime = cmp.Or(p.RestartTime, DefaultRestartTime)
		p.SelectionDeferral = cmp.Or(p.SelectionDeferral, DefaultSelectionDeferral)
		p.SelectionAllowance = cmp.Or(p.SelectionAllowance, DefaultSelectionAllowance)
		configured[p.Producer] = p
	}
	return &RIB{
		nl:         nl,
		clock:      clk,
		logger:     cfg.Logger,
		configured: configured,
		record:     newRecord(cfg.RecordPath, configured),
		registered: map[Producer]bool{},
		routes:     map[RouteKey]map[Producer]*entry{},
		installed:  map[RouteKey]map[int]Producer{},
		rules:      map[ruleKey]bool{},
		feeds:      map[*feed]struct{}{},
		feedBound:  feedQueueBound,
		touched:    map[RouteKey]struct{}{},
		originated: map[Producer][]netip.Prefix{},
		changedAt:  map[Producer]map[Family]time.Duration{},
		evidence:   map[Producer]*evidence{},
		ownPuts:    map[ownWrite]struct{}{},
		ownDeletes: map[ownWrite]int{},
	}, nil
}

// Close ends every session and feed and releases the netlink sockets. The
// routes stay in the kernel and the deadlines in the record, for the next rib
// to enforce. Every later call returns ErrNotStarted.
func (r *RIB) Close() {
	r.release()
	r.watchers.Wait()
}

func (r *RIB) release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.started = false
	clear(r.registered)
	for p := range r.configured {
		r.forgetLocked(p)
	}
	for f := range r.feeds {
		r.endFeedLocked(f, ErrNotStarted)
	}
	if r.notifications != nil {
		r.notifications.close()
		r.notifications = nil
	}
	if r.stopTimer != nil {
		r.stopTimer()
		r.stopTimer = nil
	}
	if h, ok := r.nl.(kernelHandle); ok {
		h.Close()
	}
}

// Start counts every producer that was in sync as lost now, before anything
// else. It then adopts the kernel's routes and rules by protocol number, each
// stale until its producer sends it again, and removes those of a producer
// that is not configured or whose deadline has passed. From here on it watches
// the kernel for routes that go without its doing.
func (r *RIB) Start() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started {
		return nil
	}
	now := r.clock.now()
	if err := r.record.load(now, r.logger); err != nil {
		return err
	}
	r.record.start(now)
	// Without the record on disk, the next start would count from its own
	// time and extend the deadlines.
	if err := r.record.save(); err != nil {
		return err
	}
	// Before the first read, so no change falls between the two.
	watch, err := r.nl.watch()
	if err != nil {
		return &ErrKernel{Operation: "watch", Subject: "routes", Cause: err}
	}
	if err := r.adoptLocked(); err != nil {
		watch.close()
		r.routes = map[RouteKey]map[Producer]*entry{}
		r.installed = map[RouteKey]map[int]Producer{}
		r.rules = map[ruleKey]bool{}
		return err
	}
	r.started, r.notifications = true, watch
	r.settleLocked()
	r.watchers.Go(func() { r.watchKernel(watch) })
	return nil
}

func (r *RIB) adoptLocked() error {
	routes, err := r.dumpRoutes()
	if err != nil {
		return err
	}
	rules, err := dump(func() ([]netlink.Rule, error) { return r.nl.RuleList(netlink.FAMILY_ALL) })
	if err != nil {
		return &ErrKernel{Operation: "list", Subject: "rules", Cause: err}
	}
	var errs []error
	for i := range routes {
		errs = append(errs, r.adoptRouteLocked(&routes[i]))
	}
	for i := range rules {
		errs = append(errs, r.adoptRuleLocked(&rules[i]))
	}
	for key := range r.routes {
		// A process that died between two writes left two routes.
		errs = append(errs, r.removeLosersLocked(key))
	}
	return errors.Join(errs...)
}

// Register opens a producer's session: every route and rule rib holds for it
// is stale until the producer sends it again, and goes at the convergence
// deadline if the producer has not ended its sync by then.
func (r *RIB) Register(p Producer) error {
	_, err := r.StartSession(p)
	return err
}

// StartSession is Register, and returns the families whose kernel routes
// stayed untouched since the producer's loss and the deadline now in force.
func (r *RIB) StartSession(p Producer) (Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishLocked()
	if err := r.knownLocked(p); err != nil {
		return Session{}, err
	}
	// The watcher may not have read a change that was made before this
	// registration, and a loss sent later does not undo the answer.
	if !r.readAllLocked() || r.registered[p] {
		// Not read to the end, or not lost: then nothing shows when the
		// earlier session ended.
		r.forgetLocked(p)
	}
	// A recovery deadline that has passed holds although its timer is late.
	r.enforceLocked(r.clock.now())
	r.markStaleLocked(p)
	r.registered[p] = true
	r.record.register(p, r.clock.now())
	r.settleLocked()
	return Session{Preserved: r.answerLocked(p), Deadline: r.record.entries[p].deadline}, nil
}

// Lost records that the producer's session ended without a planned stop. Its
// routes stay, stale, until it registers again or the recovery deadline.
func (r *RIB) Lost(p Producer) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishLocked()
	if err := r.knownLocked(p); err != nil {
		return err
	}
	if !r.registered[p] {
		return nil
	}
	delete(r.registered, p)
	r.endFeedsLocked(p, &ErrNotRegistered{Producer: p})
	r.markStaleLocked(p)
	// The evidence begins with an empty queue: until then the kernel may
	// drop notifications without a word.
	read := r.readAllLocked()
	now := r.clock.now()
	r.openEvidenceLocked(p, now)
	if !read {
		r.forgetLocked(p)
	}
	r.record.lose(p, now)
	r.settleLocked()
	return nil
}

// Stopped records a planned stop of the producer and removes its routes and
// rules at once. One the kernel does not give up is tried again.
func (r *RIB) Stopped(p Producer) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishLocked()
	if err := r.knownLocked(p); err != nil {
		return err
	}
	delete(r.registered, p)
	r.endFeedsLocked(p, &ErrNotRegistered{Producer: p})
	r.forgetLocked(p)
	r.markStaleLocked(p)
	err := r.removeStaleLocked(p)
	if err == nil {
		r.record.set(p, retention{phase: phaseInSync})
	} else {
		now := r.clock.now()
		r.record.set(p, retention{phase: phaseLost, anchor: now, deadline: now})
	}
	r.settleLocked()
	return err
}

func (r *RIB) markStaleLocked(p Producer) {
	for key, held := range r.routes {
		if e, ok := held[p]; ok {
			e.stale = true
			r.touchLocked(key)
		}
	}
	for key := range r.rules {
		if key.producer == p {
			r.rules[key] = true
		}
	}
}

func (r *RIB) removeStaleLocked(p Producer) error {
	return r.removeLocked(p, &kernelView{rib: r},
		func(_ RouteKey, e *entry) bool { return e.stale },
		func(_ Rule, stale bool) bool { return stale })
}

// enforceLocked removes the stale routes and rules of every producer whose
// deadline has passed. It reports whether all of them are gone.
func (r *RIB) enforceLocked(now time.Duration) bool {
	done := true
	for p, e := range r.record.entries {
		if !e.expired(now) {
			continue
		}
		if err := r.removeStaleLocked(p); err != nil {
			done = false
			r.logger.Error("rib: routes past their deadline not removed, trying again",
				slog.String("producer", string(p)), slog.Any("error", err))
		}
	}
	return done
}

// settleLocked ends every change of the record: it enforces the deadlines
// that have passed, runs a comparison with the kernel that is due, writes the
// record and waits for whichever comes next.
func (r *RIB) settleLocked() {
	now := r.clock.now()
	done := r.enforceLocked(now)
	done = r.compareDueLocked(now) && done
	if err := r.record.save(); err != nil {
		done = false
		r.logger.Error("rib: retention record not written, trying again", slog.Any("error", err))
	}
	if r.stopTimer != nil {
		r.stopTimer()
		r.stopTimer = nil
	}
	wait, due := retryInterval, !done
	for _, e := range r.record.entries {
		if e.phase != phaseInSync && !e.expired(now) {
			wait, due = min(wait, e.deadline-now), true
		}
	}
	if r.uncompared && r.compareAt > now {
		wait, due = min(wait, r.compareAt-now), true
	}
	if due {
		r.stopTimer = r.clock.after(wait, r.wake)
	}
}

// wake is the timer's call.
func (r *RIB) wake() {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishLocked()
	if r.started {
		r.settleLocked()
	}
}

// SyncRoutes makes routes and rules the producer's whole set of one table.
// It returns the routes of the request that are not installed.
func (r *RIB) SyncRoutes(p Producer, table int, routes []Route, rules []Rule) ([]RouteStatus, error) {
	return r.change(p, routes, rules, &table)
}

// AddRoutes adds or changes routes and rules of the producer. It returns the
// routes of the request that are not installed.
func (r *RIB) AddRoutes(p Producer, routes []Route, rules []Rule) ([]RouteStatus, error) {
	return r.change(p, routes, rules, nil)
}

func (r *RIB) change(p Producer, routes []Route, rules []Rule, table *int) ([]RouteStatus, error) {
	if err := validate(p, routes, rules, table); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishLocked()
	if err := r.registeredLocked(p); err != nil {
		return nil, err
	}
	var errs []error
	touched := make([]RouteKey, 0, len(routes))
	named := make(map[RouteKey]bool, len(routes))
	for _, route := range routes {
		key := RouteKey{Table: route.Table, Prefix: route.Prefix}
		route.NextHops = slices.Clone(route.NextHops)
		if r.routes[key] == nil {
			r.routes[key] = map[Producer]*entry{}
		}
		r.routes[key][p] = &entry{route: route}
		touched, named[key] = append(touched, key), true
	}
	r.sentLocked(p, named)
	kernel := &kernelView{rib: r}
	for _, key := range touched {
		errs = append(errs, r.reconcileLocked(key, kernel))
	}
	namedRules := make(map[Rule]bool, len(rules))
	for _, rule := range rules {
		namedRules[rule] = true
		errs = append(errs, r.addRuleLocked(p, rule))
	}
	if table != nil {
		errs = append(errs, r.giveUpLocked(p, kernel,
			func(key RouteKey, _ *entry) bool { return key.Table == *table && !named[key] },
			func(rule Rule, _ bool) bool { return rule.Table == *table && !namedRules[rule] }))
	}
	var missing []RouteStatus
	for _, key := range touched {
		if st := r.statusLocked(key, p); !st.Installed {
			missing = append(missing, st)
		}
	}
	return missing, errors.Join(errs...)
}

// WithdrawRoutes removes routes and rules of the producer. One it does not
// hold, another producer's included, is left alone.
func (r *RIB) WithdrawRoutes(p Producer, keys []RouteKey, rules []Rule) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishLocked()
	if err := r.registeredLocked(p); err != nil {
		return err
	}
	named := make(map[RouteKey]bool, len(keys))
	for _, key := range keys {
		named[key] = true
	}
	return r.giveUpLocked(p, &kernelView{rib: r},
		func(key RouteKey, _ *entry) bool { return named[key] },
		func(rule Rule, _ bool) bool { return slices.Contains(rules, rule) })
}

// EndOfSync removes the producer's routes and rules that are still stale. The
// producer is then in sync, and no deadline is in force for it.
func (r *RIB) EndOfSync(p Producer) error { return r.endOfSync(p, nil, false) }

// EndOfSyncOriginating is EndOfSync, and names every prefix the producer
// originates itself, beside the routes it marks as advertised. Only then can
// rib tell after a loss which families are preserved. The producer sends it
// again when the set changes: before it advertises a new prefix, and after it
// has withdrawn an old one.
func (r *RIB) EndOfSyncOriginating(p Producer, originated []netip.Prefix) error {
	for _, prefix := range originated {
		if !validPrefix(prefix) {
			return &ErrInvalidRoute{Subject: "originated prefix " + prefix.String(), Reason: "it is not a network address"}
		}
	}
	return r.endOfSync(p, slices.Clone(originated), true)
}

func (r *RIB) endOfSync(p Producer, originated []netip.Prefix, named bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishLocked()
	if err := r.registeredLocked(p); err != nil {
		return err
	}
	delete(r.evidence, p)
	delete(r.originated, p)
	err := r.removeStaleLocked(p)
	if err == nil {
		r.record.set(p, retention{phase: phaseInSync})
		if named {
			r.originated[p] = originated
		}
	}
	r.settleLocked()
	return err
}

// ListRoutes returns every route rib holds, by table, prefix and distance.
func (r *RIB) ListRoutes() ([]RouteStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started {
		return nil, ErrNotStarted
	}
	return r.statusesLocked(""), nil
}

func (s RouteStatus) metric() int { return s.Producer.distance(s.Route.Internal) }

func (r *RIB) knownLocked(p Producer) error {
	if _, ok := r.configured[p]; !ok {
		return &ErrUnknownProducer{Producer: p}
	}
	if !r.started {
		return ErrNotStarted
	}
	return nil
}

func (r *RIB) registeredLocked(p Producer) error {
	if err := r.knownLocked(p); err != nil {
		return err
	}
	if !r.registered[p] {
		return &ErrNotRegistered{Producer: p}
	}
	return nil
}

func (r *RIB) statusLocked(key RouteKey, p Producer) RouteStatus {
	e := r.routes[key][p]
	st := RouteStatus{Producer: p, Route: e.route, Stale: e.stale, Reason: e.reason}
	st.Route.NextHops = slices.Clone(e.route.NextHops)
	st.Installed = e.reason == "" && r.installed[key][st.metric()] == p
	return st
}

// candidatesLocked are the producers with a route for key, best first.
func (r *RIB) candidatesLocked(key RouteKey) []Producer {
	held := r.routes[key]
	out := make([]Producer, 0, len(held))
	for p := range held {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Producer) int {
		return cmp.Compare(a.distance(held[a].route.Internal), b.distance(held[b].route.Internal))
	})
	return out
}

// reconcileLocked installs the best route of key the kernel takes, then
// removes rib's others: the new route is there before the old one goes.
func (r *RIB) reconcileLocked(key RouteKey, kernel *kernelView) error {
	r.touchLocked(key)
	winner := -1
	for _, p := range r.candidatesLocked(key) {
		e := r.routes[key][p]
		if e.lost {
			continue
		}
		metric := p.distance(e.route.Internal)
		if winner >= 0 {
			e.reason = "a route with a lower distance is installed"
			continue
		}
		if err := r.putLocked(key, p, e.route, metric, kernel); err != nil {
			e.reason = err.Error()
			r.logger.Warn("rib: route not installed", slog.String("producer", string(p)),
				slog.String("prefix", key.Prefix.String()), slog.Int("table", key.Table), slog.Any("error", err))
			// An earlier version of this route may still be in the kernel.
			// The producer replaced it, so it goes with the losers.
			continue
		}
		e.reason, winner = "", metric
	}
	return r.deleteOthersLocked(key, winner)
}

// removeLosersLocked keeps, of the adopted routes of key, the best.
func (r *RIB) removeLosersLocked(key RouteKey) error {
	winner := -1
	for i, p := range r.candidatesLocked(key) {
		e := r.routes[key][p]
		if i == 0 {
			winner = p.distance(e.route.Internal)
			continue
		}
		e.reason = "a route with a lower distance is installed"
	}
	return r.deleteOthersLocked(key, winner)
}

func (r *RIB) deleteOthersLocked(key RouteKey, winner int) error {
	var errs []error
	for metric, p := range r.installed[key] {
		if metric == winner {
			continue
		}
		if err := r.deleteRoute(key, metric, p); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(r.installed[key], metric)
	}
	if len(r.installed[key]) == 0 {
		delete(r.installed, key)
	}
	return errors.Join(errs...)
}

// deleteRoute names the protocol number, so the kernel deletes no other
// program's route, and no scope: the kernel answers "no such route" when a
// scope differs, and a route without a gateway has another one.
func (r *RIB) deleteRoute(key RouteKey, metric int, p Producer) error {
	r.wroteLocked(key)
	err := r.nl.RouteDel(&netlink.Route{
		Table: key.Table, Dst: ipNet(key.Prefix), Priority: metric,
		Protocol: netlink.RouteProtocol(p.protocol()), Family: familyOf(key.Prefix.Addr()),
		Scope: netlink.SCOPE_NOWHERE,
	})
	if err != nil && !errors.Is(err, unix.ESRCH) {
		return &ErrKernel{Operation: "delete", Subject: "route " + key.Prefix.String(), Cause: err}
	}
	if err == nil {
		r.ownDeleteLocked(key, metric, p)
	}
	return nil
}

// putLocked writes one route. The first write never replaces, so the kernel
// itself refuses one whose place is taken; only when every route there is the
// producer's own is it replaced.
func (r *RIB) putLocked(key RouteKey, p Producer, route Route, metric int, kernel *kernelView) error {
	nlRoute, err := r.toKernel(route, p, metric)
	if err != nil {
		return err
	}
	err = r.nl.RouteAdd(nlRoute)
	if errors.Is(err, unix.EEXIST) {
		own, readErr := kernel.holdsOnly(kernelKey{RouteKey: key, metric: metric}, p)
		switch {
		case readErr != nil:
			return readErr
		case !own:
			return ErrForeignRoute
		}
		err = r.nl.RouteReplace(nlRoute)
	}
	r.wroteLocked(key)
	if err != nil {
		return &ErrKernel{Operation: "install", Subject: "route " + key.Prefix.String(), Cause: err}
	}
	if r.installed[key] == nil {
		r.installed[key] = map[int]Producer{}
	}
	r.installed[key][metric] = p
	r.ownPuts[ownWrite{kernelKey{RouteKey: key, metric: metric}, p.protocol()}] = struct{}{}
	return nil
}

func (r *RIB) addRuleLocked(p Producer, rule Rule) error {
	key := ruleKey{producer: p, rule: rule}
	if _, held := r.rules[key]; held {
		r.rules[key] = false
		return nil
	}
	if err := r.nl.RuleAdd(ruleToKernel(rule, p)); err != nil {
		return &ErrKernel{Operation: "install", Subject: "rule from " + rule.Src.String(), Cause: err}
	}
	r.rules[key] = false
	return nil
}

// removeLocked drops the producer's routes and rules the two functions pick.
func (r *RIB) removeLocked(p Producer, kernel *kernelView, route func(RouteKey, *entry) bool, rule func(Rule, bool) bool) error {
	var errs []error
	// Rules go first: a rule without its table's routes sends traffic nowhere.
	for key, stale := range r.rules {
		if key.producer != p || !rule(key.rule, stale) {
			continue
		}
		if err := r.nl.RuleDel(ruleToKernel(key.rule, p)); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, &ErrKernel{Operation: "delete", Subject: "rule from " + key.rule.Src.String(), Cause: err})
			continue
		}
		delete(r.rules, key)
	}
	for key, held := range r.routes {
		e, ok := held[p]
		if !ok || !route(key, e) {
			continue
		}
		delete(held, p)
		if err := r.reconcileLocked(key, kernel); err != nil {
			// The kernel still has it: held as stale, so the next
			// EndOfSync or withdrawal tries again.
			e.stale, held[p] = true, e
			errs = append(errs, err)
			continue
		}
		if len(held) == 0 {
			delete(r.routes, key)
		}
	}
	return errors.Join(errs...)
}

func (r *RIB) adoptRouteLocked(kr *netlink.Route) error {
	p, ours := producerOf(int(kr.Protocol))
	if !ours {
		return nil
	}
	prefix := prefixOf(kr)
	key := RouteKey{Table: kr.Table, Prefix: prefix}
	internal, known := p.internalOf(kr.Priority)
	if _, configured := r.configured[p]; !configured || !known {
		return r.deleteRoute(key, kr.Priority, p)
	}
	route := Route{Table: kr.Table, Prefix: prefix, Internal: internal, NextHops: r.nextHopsOf(kr)}
	if r.installed[key] == nil {
		r.installed[key] = map[int]Producer{}
	}
	r.installed[key][kr.Priority] = p
	if r.routes[key] == nil {
		r.routes[key] = map[Producer]*entry{}
	}
	if other, dup := r.routes[key][p]; dup && !other.route.Internal {
		return nil
	}
	r.routes[key][p] = &entry{route: route, stale: true}
	return nil
}

func (r *RIB) adoptRuleLocked(kr *netlink.Rule) error {
	p, ours := producerOf(int(kr.Protocol))
	if !ours {
		return nil
	}
	rule := Rule{Priority: kr.Priority, Table: kr.Table, Src: prefixOfNet(kr.Src), Dst: prefixOfNet(kr.Dst)}
	if _, configured := r.configured[p]; configured && validateRule(p, rule) == nil {
		r.rules[ruleKey{producer: p, rule: rule}] = true
		return nil
	}
	if err := r.nl.RuleDel(kr); err != nil && !errors.Is(err, unix.ENOENT) {
		return &ErrKernel{Operation: "delete", Subject: "rule from " + rule.Src.String(), Cause: err}
	}
	return nil
}

// kernelView is the kernel's routes read at most once for one request, when
// a route's place turns out to be taken.
type kernelView struct {
	rib    *RIB
	routes map[kernelKey][]int
}

// holdsOnly reports whether every route at key is the producer's own.
func (v *kernelView) holdsOnly(key kernelKey, p Producer) (bool, error) {
	if err := v.read(); err != nil {
		return false, err
	}
	held := v.routes[key]
	return len(held) > 0 && !slices.ContainsFunc(held, func(protocol int) bool { return protocol != p.protocol() }), nil
}

// holds reports whether one of the routes at key is the producer's. The view
// must have been read.
func (v *kernelView) holds(key kernelKey, p Producer) bool {
	return slices.Contains(v.routes[key], p.protocol())
}

func (v *kernelView) read() error {
	if v.routes != nil {
		return nil
	}
	routes, err := v.rib.dumpRoutes()
	if err != nil {
		return err
	}
	v.routes = make(map[kernelKey][]int, len(routes))
	for i := range routes {
		k := kernelKey{RouteKey: RouteKey{Table: routes[i].Table, Prefix: prefixOf(&routes[i])}, metric: routes[i].Priority}
		v.routes[k] = append(v.routes[k], int(routes[i].Protocol))
	}
	return nil
}

func (r *RIB) dumpRoutes() ([]netlink.Route, error) {
	var out []netlink.Route
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := dump(func() ([]netlink.Route, error) {
			// Table 0 with the table filter reads every table.
			return r.nl.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
		})
		if err != nil {
			return nil, &ErrKernel{Operation: "list", Subject: "routes", Cause: err}
		}
		for i := range routes {
			routes[i].Family = family
		}
		out = append(out, routes...)
	}
	return out, nil
}

// dump repeats a read the kernel reports as interrupted: its result misses
// entries.
func dump[T any](read func() ([]T, error)) ([]T, error) {
	var out []T
	var err error
	for range dumpAttempts {
		if out, err = read(); !errors.Is(err, netlink.ErrDumpInterrupted) {
			return out, err
		}
	}
	return nil, err
}

func (r *RIB) toKernel(route Route, p Producer, metric int) (*netlink.Route, error) {
	out := &netlink.Route{
		Table: route.Table, Dst: ipNet(route.Prefix), Priority: metric,
		Protocol: netlink.RouteProtocol(p.protocol()), Family: familyOf(route.Prefix.Addr()),
		Scope: netlink.SCOPE_LINK,
	}
	hops := make([]*netlink.NexthopInfo, 0, len(route.NextHops))
	for _, hop := range route.NextHops {
		info := &netlink.NexthopInfo{}
		if hop.Interface != "" {
			link, err := r.nl.LinkByName(hop.Interface)
			if err != nil {
				return nil, &ErrKernel{Operation: "find", Subject: "interface " + hop.Interface, Cause: err}
			}
			info.LinkIndex = link.Attrs().Index
		}
		if hop.Gateway.IsValid() {
			info.Gw = hop.Gateway.AsSlice()
			out.Scope = netlink.SCOPE_UNIVERSE
		}
		hops = append(hops, info)
	}
	if len(hops) == 1 {
		out.LinkIndex, out.Gw = hops[0].LinkIndex, hops[0].Gw
	} else {
		out.MultiPath = hops
	}
	return out, nil
}

func (r *RIB) nextHopsOf(kr *netlink.Route) []NextHop {
	hops := kr.MultiPath
	if len(hops) == 0 {
		hops = []*netlink.NexthopInfo{{LinkIndex: kr.LinkIndex, Gw: kr.Gw}}
	}
	out := make([]NextHop, 0, len(hops))
	for _, hop := range hops {
		var next NextHop
		if gw, ok := netip.AddrFromSlice(hop.Gw); ok {
			next.Gateway = gw.Unmap()
		}
		if hop.LinkIndex != 0 {
			// A link that is gone took the route with it; the entry stays
			// stale and goes at the producer's EndOfSync.
			if link, err := r.nl.LinkByIndex(hop.LinkIndex); err == nil {
				next.Interface = link.Attrs().Name
			}
		}
		out = append(out, next)
	}
	return out
}

func ruleToKernel(rule Rule, p Producer) *netlink.Rule {
	out := netlink.NewRule()
	out.Priority, out.Table = rule.Priority, rule.Table
	out.Family = familyOf(rule.Src.Addr())
	out.Src = ipNet(rule.Src)
	if rule.Dst.IsValid() {
		out.Dst = ipNet(rule.Dst)
	}
	out.Protocol = uint8(p.protocol())
	return out
}

func validate(p Producer, routes []Route, rules []Rule, table *int) error {
	seen := make(map[RouteKey]bool, len(routes))
	for _, route := range routes {
		if err := validateRoute(p, route); err != nil {
			return err
		}
		key := RouteKey{Table: route.Table, Prefix: route.Prefix}
		if seen[key] {
			return &ErrInvalidRoute{Subject: "route " + route.Prefix.String(), Reason: "named twice"}
		}
		seen[key] = true
		if table != nil && route.Table != *table {
			return &ErrInvalidRoute{Subject: "route " + route.Prefix.String(), Reason: "not in the table being synchronized"}
		}
	}
	for _, rule := range rules {
		if err := validateRule(p, rule); err != nil {
			return err
		}
		if table != nil && rule.Table != *table {
			return &ErrInvalidRoute{Subject: "rule from " + rule.Src.String(), Reason: "not for the table being synchronized"}
		}
	}
	return nil
}

func validateRoute(p Producer, route Route) error {
	invalid := func(format string, args ...any) error {
		return &ErrInvalidRoute{Subject: "route " + route.Prefix.String(), Reason: fmt.Sprintf(format, args...)}
	}
	switch {
	case !validPrefix(route.Prefix):
		return invalid("the prefix is not a network address")
	case !validTable(route.Table):
		return invalid("table %d cannot hold a producer's route", route.Table)
	case p == BGP && route.Table != MainTable:
		return invalid("a BGP route goes into the main table")
	case p != BGP && route.Internal:
		return invalid("only a BGP route is internal")
	case len(route.NextHops) == 0:
		return invalid("no next hop")
	}
	for _, hop := range route.NextHops {
		switch {
		case !hop.Gateway.IsValid() && hop.Interface == "":
			return invalid("a next hop has no gateway and no interface")
		case hop.Gateway.IsValid() && (hop.Gateway.Is4() != route.Prefix.Addr().Is4() || hop.Gateway.Zone() != "" ||
			hop.Gateway.Is4In6() || hop.Gateway.IsUnspecified() || hop.Gateway.IsMulticast()):
			return invalid("gateway %s cannot be its next hop", hop.Gateway)
		case hop.Gateway.IsLinkLocalUnicast() && hop.Interface == "":
			return invalid("the link-local gateway %s has no interface", hop.Gateway)
		}
	}
	return nil
}

func validateRule(p Producer, rule Rule) error {
	invalid := func(reason string) error {
		return &ErrInvalidRoute{Subject: "rule from " + rule.Src.String(), Reason: reason}
	}
	switch {
	case p != Tunnels:
		return invalid("producer " + string(p) + " has no rules")
	case !validPrefix(rule.Src):
		return invalid("the source is not a network address")
	case rule.Dst.IsValid() && (!validPrefix(rule.Dst) || rule.Dst.Addr().Is4() != rule.Src.Addr().Is4()):
		return invalid("the destination is not a network address of the source's family")
	case !validTable(rule.Table):
		return invalid("its table cannot hold a producer's route")
	case rule.Priority < 1 || rule.Priority > maxRulePriority:
		return invalid("the priority is out of range")
	}
	return nil
}

// validTable refuses the unspecified table and the kernel's own local table.
func validTable(table int) bool { return table > 0 && table != unix.RT_TABLE_LOCAL }

func validPrefix(p netip.Prefix) bool {
	return p.IsValid() && p == p.Masked() && !p.Addr().Is4In6()
}

func familyOf(addr netip.Addr) int {
	if addr.Is4() {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// prefixOf is the route's destination; netlink gives a default route none.
func prefixOf(kr *netlink.Route) netip.Prefix {
	if kr.Dst != nil {
		return prefixOfNet(kr.Dst)
	}
	if kr.Family == netlink.FAMILY_V6 {
		return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}
	return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
}

func prefixOfNet(n *net.IPNet) netip.Prefix {
	if n == nil {
		return netip.Prefix{}
	}
	bits, size := n.Mask.Size()
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}
	}
	if size == 32 {
		addr = addr.Unmap()
	}
	return netip.PrefixFrom(addr, bits)
}
