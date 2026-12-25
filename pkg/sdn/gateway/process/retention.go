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

// The retention record of docs/gateway/supervisor.md (d), "Retention across
// rib failure": one entry per configured route producer, kept by the
// supervisor because it outlives every child, with every anchor and deadline
// an absolute CLOCK_BOOTTIME instant that no rib restart moves. Callers pass
// the instant of each event; the record never reads a clock itself, so the
// transitions are tested on fixed instants.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	vnl "github.com/vishvananda/netlink"
)

// ProducerPhase is a retention entry's phase.
type ProducerPhase string

const (
	// PhaseInSync: the producer is in sync with rib; no deadline is in force.
	PhaseInSync ProducerPhase = "in-sync"
	// PhaseLost: lost at the anchor L; the recovery deadline is in force.
	PhaseLost ProducerPhase = "lost"
	// PhaseRegistered: re-registered at the anchor G; the convergence
	// deadline is in force.
	PhaseRegistered ProducerPhase = "registered"
)

// ProducerEvent is the event of an X_PRODUCER= report from rib.
type ProducerEvent string

const (
	// ProducerDropped: rib saw the producer's session drop.
	ProducerDropped ProducerEvent = "dropped"
	// ProducerRegistered: rib saw the producer register.
	ProducerRegistered ProducerEvent = "registered"
	// ProducerSynced: rib saw the producer's EndOfSync.
	ProducerSynced ProducerEvent = "synced"
)

// ProducerReport is one X_PRODUCER=<name> <event> <boottime-usec> line.
type ProducerReport struct {
	Producer string
	Event    ProducerEvent
	// At is the CLOCK_BOOTTIME instant rib saw the event.
	At time.Duration
}

// ProducerConfig is a configured route producer: its kernel protocol number
// and the bounds its deadlines are computed from.
type ProducerConfig struct {
	Name string
	// Protocol is the rtm_protocol / FRA_PROTOCOL number of its routes.
	Protocol int
	// RestartTime bounds the recovery deadline (L + RestartTime).
	RestartTime time.Duration
	// DeferralTime and SelectionAllowance bound the convergence deadline
	// (G + DeferralTime + SelectionAllowance).
	DeferralTime       time.Duration
	SelectionAllowance time.Duration
}

// FamilyPair is a producer's recorded forwarding state in one address
// family: route count, SHA-256 digest and the watch generation of the rib
// that reported it.
type FamilyPair struct {
	Count      int    `json:"count"`
	Digest     string `json:"digest"`
	Generation uint64 `json:"generation"`
}

// RetentionEntry is one producer's entry. Anchor and Deadline are
// CLOCK_BOOTTIME instants; both are zero in sync.
type RetentionEntry struct {
	Phase    ProducerPhase
	Anchor   time.Duration
	Deadline time.Duration
	// Unrecorded: created by a start transition, so no record says its
	// routes were ever installed this boot; cleared in sync.
	Unrecorded bool
	// Removed: the supervisor deleted the producer's routes at the
	// deadline in force; cleared at the next registration.
	Removed bool
	// Pairs, Invalid and Unverifiable are keyed by family (inet, inet6).
	Pairs        map[string]FamilyPair
	Invalid      map[string]bool
	Unverifiable map[string]bool
}

func (e RetentionEntry) clone() RetentionEntry {
	e.Pairs = cloneMap(e.Pairs)
	e.Invalid = cloneMap(e.Invalid)
	e.Unverifiable = cloneMap(e.Unverifiable)
	return e
}

func cloneMap[V any](m map[string]V) map[string]V {
	if m == nil {
		return nil
	}
	out := make(map[string]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// retentionFile is the persisted form; instants are microseconds.
type retentionFile struct {
	WatchGeneration uint64                     `json:"watch_generation"`
	Entries         map[string]retentionEntryJ `json:"entries"`
}

type retentionEntryJ struct {
	Phase        ProducerPhase         `json:"phase"`
	AnchorUsec   int64                 `json:"anchor_usec"`
	DeadlineUsec int64                 `json:"deadline_usec"`
	Unrecorded   bool                  `json:"unrecorded,omitempty"`
	Removed      bool                  `json:"removed,omitempty"`
	Pairs        map[string]FamilyPair `json:"pairs,omitempty"`
	Invalid      map[string]bool       `json:"invalid,omitempty"`
	Unverifiable map[string]bool       `json:"unverifiable,omitempty"`
}

// ProtocolRouteOps is the netlink seam the supervisor deletes a producer's
// routes and rules through while no rib runs; *tunnel's NetlinkOps and the
// netlink package's handle have this shape.
type ProtocolRouteOps interface {
	RouteListFiltered(family int, filter *vnl.Route, mask uint64) ([]vnl.Route, error)
	RouteDel(route *vnl.Route) error
	RuleList(family int) ([]vnl.Rule, error)
	RuleDel(rule *vnl.Rule) error
}

// RetentionRecord is the supervisor's retention record, persisted by
// write-and-rename at its path on every change.
type RetentionRecord struct {
	mu         sync.Mutex
	path       string
	producers  map[string]ProducerConfig
	generation uint64
	entries    map[string]*RetentionEntry
	// ribRunning is not persisted: a supervisor that reads the record back
	// has launched no rib yet.
	ribRunning bool
}

// LoadRetentionRecord reads the record at path (a missing file is an empty
// record, as after a boot) for the configured producers. Entries of
// producers no longer configured are dropped.
func LoadRetentionRecord(path string, producers []ProducerConfig) (*RetentionRecord, error) {
	r := &RetentionRecord{
		path:      path,
		producers: make(map[string]ProducerConfig, len(producers)),
		entries:   map[string]*RetentionEntry{},
	}
	for _, p := range producers {
		r.producers[p.Name] = p
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, &ErrRetentionRecord{Path: path, Op: "read", Cause: err}
	}
	var f retentionFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, &ErrRetentionRecord{Path: path, Op: "decode", Cause: err}
	}
	r.generation = f.WatchGeneration
	for name, e := range f.Entries {
		if _, ok := r.producers[name]; !ok {
			continue
		}
		switch e.Phase {
		case PhaseInSync, PhaseLost, PhaseRegistered:
		default:
			return nil, &ErrRetentionRecord{Path: path, Op: "decode", Cause: fmt.Errorf("producer %q has unknown phase %q", name, e.Phase)}
		}
		r.entries[name] = &RetentionEntry{
			Phase:        e.Phase,
			Anchor:       time.Duration(e.AnchorUsec) * time.Microsecond,
			Deadline:     time.Duration(e.DeadlineUsec) * time.Microsecond,
			Unrecorded:   e.Unrecorded,
			Removed:      e.Removed,
			Pairs:        e.Pairs,
			Invalid:      e.Invalid,
			Unverifiable: e.Unverifiable,
		}
	}
	return r, nil
}

// Entry returns a copy of a producer's entry.
func (r *RetentionRecord) Entry(name string) (RetentionEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[name]
	if !ok {
		return RetentionEntry{}, false
	}
	return e.clone(), true
}

// WatchGeneration is the generation of the last rib launched.
func (r *RetentionRecord) WatchGeneration() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.generation
}

// StartTransition is the supervisor's first act after it reads the record
// and before it launches any child: every entry in sync, and every
// configured producer with no entry (marked unrecorded), moves to lost at s;
// an entry already lost or re-registered keeps its anchor and deadline.
func (r *RetentionRecord) StartTransition(s time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ribRunning = false
	for _, name := range r.producerNames() {
		e, ok := r.entries[name]
		if !ok {
			e = &RetentionEntry{Phase: PhaseInSync, Unrecorded: true}
			r.entries[name] = e
		}
		if e.Phase == PhaseInSync {
			r.loseLocked(name, e, s)
		}
	}
	return r.persistLocked()
}

// ProducerReaped records the reap of a producer process (a crash or a
// watchdog kill) at l: an entry in sync or re-registered is lost at l (a
// crash while re-registered is a new loss); one already lost keeps its
// anchor.
func (r *RetentionRecord) ProducerReaped(name string, l time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, err := r.entryLocked(name)
	if err != nil {
		return err
	}
	if e.Phase == PhaseLost {
		return nil
	}
	r.loseLocked(name, e, l)
	return r.persistLocked()
}

// RibReaped records the reap of rib at l: every entry in sync is lost at l;
// entries already lost or re-registered keep their anchors.
func (r *RetentionRecord) RibReaped(l time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ribRunning = false
	for _, name := range r.producerNames() {
		if e, ok := r.entries[name]; ok && e.Phase == PhaseInSync {
			r.loseLocked(name, e, l)
		}
	}
	return r.persistLocked()
}

// ApplyProducerReport applies a parsed X_PRODUCER= report from rib.
func (r *RetentionRecord) ApplyProducerReport(rep ProducerReport) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.producers[rep.Producer]
	if !ok {
		return &ErrUnknownProducer{Producer: rep.Producer}
	}
	e, ok := r.entries[rep.Producer]
	if !ok {
		// A producer with no entry is first recorded at its EndOfSync;
		// until then nothing is retained for it.
		if rep.Event != ProducerSynced {
			return nil
		}
		e = &RetentionEntry{Phase: PhaseInSync}
		r.entries[rep.Producer] = e
	}
	switch rep.Event {
	case ProducerDropped:
		if e.Phase == PhaseLost {
			return nil
		}
		r.loseLocked(rep.Producer, e, rep.At)
	case ProducerRegistered:
		// Only a lost entry re-registers; a re-registered entry keeps its G
		// until EndOfSync, whichever rib it registers with.
		if e.Phase != PhaseLost {
			return nil
		}
		e.Phase = PhaseRegistered
		e.Anchor = rep.At
		e.Deadline = rep.At + p.DeferralTime + p.SelectionAllowance
		e.Removed = false
	case ProducerSynced:
		e.Phase = PhaseInSync
		e.Anchor, e.Deadline = 0, 0
		e.Unrecorded, e.Removed = false, false
		// Recovery is complete: the invalidation flags clear, and the
		// record is live again under the reporting rib's watch.
		e.Invalid, e.Unverifiable = nil, nil
	default:
		return &ErrNotifyMalformed{Line: "X_PRODUCER=" + rep.Producer, Reason: "unknown event " + string(rep.Event)}
	}
	return r.persistLocked()
}

// PlannedStop records a planned stop of the producer (STOPPING=1, or a
// configuration that disables it), which withdraws its routes at once: the
// entry is in sync with no pairs.
func (r *RetentionRecord) PlannedStop(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.producers[name]; !ok {
		return &ErrUnknownProducer{Producer: name}
	}
	r.entries[name] = &RetentionEntry{Phase: PhaseInSync}
	return r.persistLocked()
}

// SetFamilyPair stores a family pair rib reported for a live producer. A
// pair for a lost (frozen) producer is ignored, so a report racing the reap
// leaves the older pair, which errs towards F clear.
func (r *RetentionRecord) SetFamilyPair(name, family string, pair FamilyPair) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, err := r.entryLocked(name)
	if err != nil {
		return err
	}
	if err := checkFamily(family); err != nil {
		return err
	}
	if e.Phase == PhaseLost {
		return nil
	}
	if e.Pairs == nil {
		e.Pairs = map[string]FamilyPair{}
	}
	e.Pairs[family] = pair
	return r.persistLocked()
}

// SetInvalid sets a frozen family's invalidation flag. It holds until
// recovery completes (EndOfSync or removal at the deadline).
func (r *RetentionRecord) SetInvalid(name, family string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, err := r.entryLocked(name)
	if err != nil {
		return err
	}
	if err := checkFamily(family); err != nil {
		return err
	}
	if e.Phase != PhaseLost {
		return nil
	}
	if e.Invalid == nil {
		e.Invalid = map[string]bool{}
	}
	e.Invalid[family] = true
	return r.persistLocked()
}

// NextRibLaunch advances the watch generation, writes the record before the
// exec, and returns rib's launch arguments: --watch-generation=<n>, then one
// <producer>=<phase>,<deadline-usec>[,unrecorded][,<family>=<count>:<sha256>:<gen>]...
// [,unverifiable=<family>]...[,invalid=<family>]... per entry not in sync.
func (r *RetentionRecord) NextRibLaunch() ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.generation++
	if err := r.persistLocked(); err != nil {
		r.generation--
		return nil, err
	}
	r.ribRunning = true
	args := []string{"--watch-generation=" + strconv.FormatUint(r.generation, 10)}
	for _, name := range r.producerNames() {
		e, ok := r.entries[name]
		if !ok || e.Phase == PhaseInSync {
			continue
		}
		fields := []string{string(e.Phase), strconv.FormatInt(e.Deadline.Microseconds(), 10)}
		if e.Unrecorded {
			fields = append(fields, "unrecorded")
		}
		for _, fam := range sortedKeys(e.Pairs) {
			p := e.Pairs[fam]
			fields = append(fields, fmt.Sprintf("%s=%d:%s:%d", fam, p.Count, p.Digest, p.Generation))
		}
		for _, fam := range sortedTrue(e.Unverifiable) {
			fields = append(fields, "unverifiable="+fam)
		}
		for _, fam := range sortedTrue(e.Invalid) {
			fields = append(fields, "invalid="+fam)
		}
		args = append(args, name+"="+strings.Join(fields, ","))
	}
	return args, nil
}

// EnforceDeadlines is the supervisor's enforcement while no rib runs: for
// every producer whose deadline in force has passed at now and whose routes
// are not yet removed, it deletes every route and rule under that
// producer's protocol number in every table, and drops its pairs. It
// returns the producers it removed. With a rib running it refuses: rib
// enforces, and the two never write at the same time.
func (r *RetentionRecord) EnforceDeadlines(now time.Duration, ops ProtocolRouteOps) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ribRunning {
		return nil, &ErrRibRunning{}
	}
	var removed []string
	for _, name := range r.producerNames() {
		e, ok := r.entries[name]
		if !ok || e.Phase == PhaseInSync || e.Removed || e.Deadline > now {
			continue
		}
		if err := DeleteByProtocol(ops, r.producers[name].Protocol); err != nil {
			return removed, &ErrRetentionDelete{Producer: name, Cause: err}
		}
		e.Removed = true
		e.Pairs, e.Invalid, e.Unverifiable = nil, nil, nil
		removed = append(removed, name)
		if err := r.persistLocked(); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

// DeleteByProtocol deletes every IPv4 and IPv6 route in every table, and
// every rule, whose protocol number is protocol; it touches no other.
func DeleteByProtocol(ops ProtocolRouteOps, protocol int) error {
	for _, family := range []int{vnl.FAMILY_V4, vnl.FAMILY_V6} {
		// RT_FILTER_TABLE with RT_TABLE_UNSPEC: without it netlink skips
		// every table but main.
		filter := &vnl.Route{Protocol: vnl.RouteProtocol(protocol), Table: 0}
		routes, err := ops.RouteListFiltered(family, filter, vnl.RT_FILTER_PROTOCOL|vnl.RT_FILTER_TABLE)
		if err != nil {
			return fmt.Errorf("list routes: %w", err)
		}
		for i := range routes {
			if int(routes[i].Protocol) != protocol {
				continue
			}
			if err := ops.RouteDel(&routes[i]); err != nil {
				return fmt.Errorf("delete route %s: %w", routes[i].String(), err)
			}
		}
		rules, err := ops.RuleList(family)
		if err != nil {
			return fmt.Errorf("list rules: %w", err)
		}
		for i := range rules {
			if int(rules[i].Protocol) != protocol {
				continue
			}
			if err := ops.RuleDel(&rules[i]); err != nil {
				return fmt.Errorf("delete rule %s: %w", rules[i].String(), err)
			}
		}
	}
	return nil
}

// loseLocked moves an entry to lost at l with its recovery deadline. Its
// pairs are kept, frozen; frozen while no rib runs, no watch spans the
// freeze, so every recorded family is stored unverifiable.
func (r *RetentionRecord) loseLocked(name string, e *RetentionEntry, l time.Duration) {
	e.Phase = PhaseLost
	e.Anchor = l
	e.Deadline = l + r.producers[name].RestartTime
	if !r.ribRunning {
		for fam := range e.Pairs {
			if e.Unverifiable == nil {
				e.Unverifiable = map[string]bool{}
			}
			e.Unverifiable[fam] = true
		}
	}
}

func (r *RetentionRecord) entryLocked(name string) (*RetentionEntry, error) {
	if _, ok := r.producers[name]; !ok {
		return nil, &ErrUnknownProducer{Producer: name}
	}
	e, ok := r.entries[name]
	if !ok {
		// A configured producer with no entry was never in sync this boot:
		// it is created in sync so the event that names it applies.
		e = &RetentionEntry{Phase: PhaseInSync}
		r.entries[name] = e
	}
	return e, nil
}

func (r *RetentionRecord) producerNames() []string {
	return sortedKeys(r.producers)
}

// persistLocked writes the record by write-and-rename.
func (r *RetentionRecord) persistLocked() error {
	f := retentionFile{WatchGeneration: r.generation, Entries: make(map[string]retentionEntryJ, len(r.entries))}
	for name, e := range r.entries {
		f.Entries[name] = retentionEntryJ{
			Phase:        e.Phase,
			AnchorUsec:   e.Anchor.Microseconds(),
			DeadlineUsec: e.Deadline.Microseconds(),
			Unrecorded:   e.Unrecorded,
			Removed:      e.Removed,
			Pairs:        e.Pairs,
			Invalid:      e.Invalid,
			Unverifiable: e.Unverifiable,
		}
	}
	data, err := json.Marshal(f)
	if err != nil {
		return &ErrRetentionRecord{Path: r.path, Op: "encode", Cause: err}
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.path), "."+filepath.Base(r.path)+".*")
	if err != nil {
		return &ErrRetentionRecord{Path: r.path, Op: "create", Cause: err}
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(data)
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmpName, r.path)
	}
	if werr != nil {
		_ = os.Remove(tmpName)
		return &ErrRetentionRecord{Path: r.path, Op: "write", Cause: werr}
	}
	return nil
}

func checkFamily(family string) error {
	if family != "inet" && family != "inet6" {
		return &ErrNotifyMalformed{Line: family, Reason: "family must be inet or inet6"}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func sortedTrue(m map[string]bool) []string {
	var keys []string
	for k, v := range m {
		if v {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

// parseProducerReport parses the value of an X_PRODUCER= assignment:
// <name> <dropped|registered|synced> <boottime-usec>.
func parseProducerReport(value string) (ProducerReport, error) {
	fields := strings.Split(value, " ")
	if len(fields) != 3 || fields[0] == "" {
		return ProducerReport{}, errors.New("X_PRODUCER must be <name> <dropped|registered|synced> <boottime-usec>")
	}
	ev := ProducerEvent(fields[1])
	switch ev {
	case ProducerDropped, ProducerRegistered, ProducerSynced:
	default:
		return ProducerReport{}, fmt.Errorf("X_PRODUCER event %q is not dropped, registered or synced", fields[1])
	}
	if fields[2] == "" || fields[2][0] < '0' || fields[2][0] > '9' {
		return ProducerReport{}, errors.New("X_PRODUCER time must be a non-negative decimal")
	}
	usec, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil {
		return ProducerReport{}, errors.New("X_PRODUCER time must be a non-negative decimal")
	}
	return ProducerReport{Producer: fields[0], Event: ev, At: time.Duration(usec) * time.Microsecond}, nil
}
