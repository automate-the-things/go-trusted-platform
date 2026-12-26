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

package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

// maxReplacedStarts bounds the replaced start IDs kept per gateway. A report
// is late by one or two starts at most, so a short list is enough.
const maxReplacedStarts = 16

// minBytesPerConnection is the least a connection puts on the link: one
// packet, which on Ethernet is a frame of at least 64 bytes. It turns the
// bound on bytes into the bound on connections opened.
const minBytesPerConnection = 64

// maxOverflowErrors bounds the entries one report's overflow error names.
const maxOverflowErrors = 8

// TrafficReport is the traffic section of a gateway's telemetry report: the
// counters of every tenant since the gateway's meter started.
type TrafficReport struct {
	// StartID identifies the run of the meter. It changes when the counters
	// start again from zero.
	StartID string `json:"start_id"`
	// Counters are cumulative since StartID.
	Counters []sdkmetering.TrafficCounters `json:"counters,omitempty"`
}

// TrafficStore keeps the traffic totals the gateways reported.
type TrafficStore interface {
	// Add counts report, received from gatewayID over a link of linkRateMbps,
	// into the totals. A report that was already counted adds nothing and is
	// no error. ErrTrafficLate and ErrTrafficRate refuse the whole report
	// and change nothing.
	Add(gatewayID string, linkRateMbps uint64, report *TrafficReport) error
	// Totals returns gatewayID's totals ordered by tenant and point; none
	// for a gateway that never reported traffic.
	Totals(gatewayID string) ([]sdkmetering.TrafficCounters, error)
}

// trafficKey identifies one total of a gateway.
type trafficKey struct {
	tenant string
	point  sdkmetering.Point
}

func trafficKeyOf(c *sdkmetering.TrafficCounters) trafficKey {
	return trafficKey{tenant: c.TenantID, point: c.Point}
}

// trafficValues are the cumulative values an entry last reported.
type trafficValues struct {
	StartID           string `json:"start_id"`
	BytesIn           uint64 `json:"bytes_in"`
	BytesOut          uint64 `json:"bytes_out"`
	ConnectionsOpened uint64 `json:"connections_opened"`
}

// trafficEntry is one tenant's total at one point of a gateway.
type trafficEntry struct {
	Total sdkmetering.TrafficCounters `json:"total"`
	Last  trafficValues               `json:"last"`
}

// trafficFile is the stored record of one gateway.
type trafficFile struct {
	GatewayID string `json:"gateway_id"`
	// StartID is the start of the newest counted report.
	StartID string `json:"start_id"`
	// Replaced are the starts before StartID, oldest first.
	Replaced []string `json:"replaced,omitempty"`
	// AcceptedAt is the time of the last accepted report; zero when none was
	// accepted or the record does not tell.
	AcceptedAt time.Time      `json:"accepted_at,omitzero"`
	Entries    []trafficEntry `json:"entries,omitempty"`
}

// TrafficFileStore is the file-backed TrafficStore. It writes one JSON file
// per gateway with the rules of FileStore, and needs a folder of its own
// because FileStore.List reads every JSON file in its root.
type TrafficFileStore struct {
	// Now is the clock; nil means time.Now. It is set before the first Add.
	Now func() time.Time

	root string
	mu   sync.Mutex
}

// NewTrafficFileStore prepares root and returns a ready store.
func NewTrafficFileStore(root string) (*TrafficFileStore, error) {
	if root == "" {
		return nil, errInvalidStateConfig{Field: "root", Reason: "cannot be empty"}
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, &WrappedError{Msg: fmt.Sprintf("gateway/state: mkdir %s", root), Err: err}
	}
	return &TrafficFileStore{root: root}, nil
}

// Add implements TrafficStore. An entry whose total would overflow is
// refused with ErrTrafficOverflow and keeps its total; the report's other
// entries count.
//
// The first report of a gateway sets the time and the run, and adds nothing:
// its values stay uncounted growth, which the next report counts. From then
// on the growth of one report, summed over its entries, is at most what the
// link carries in the time since the last accepted report.
func (s *TrafficFileStore) Add(gatewayID string, linkRateMbps uint64, report *TrafficReport) error {
	if gatewayID == "" {
		return errInvalidStateConfig{Field: "traffic.gateway_id", Reason: "empty"}
	}
	if report == nil {
		return errInvalidStateConfig{Field: "traffic", Reason: "nil"}
	}
	if report.StartID == "" {
		return errInvalidStateConfig{Field: "traffic.start_id", Reason: "empty"}
	}
	seen := make(map[trafficKey]struct{}, len(report.Counters))
	for i := range report.Counters {
		k := trafficKeyOf(&report.Counters[i])
		if _, dup := seen[k]; dup {
			return errInvalidStateConfig{Field: "traffic.counters", Reason: fmt.Sprintf("tenant %q is listed twice at %s %q", k.tenant, k.point.Kind, k.point.ID)}
		}
		seen[k] = struct{}{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.load(gatewayID)
	if err != nil {
		return err
	}
	if err := file.checkOrder(report); err != nil {
		return err
	}
	now := s.now()
	first := file.AcceptedAt.IsZero()
	if !first {
		if err := file.checkGrowth(report, linkRateMbps, now.Sub(file.AcceptedAt)); err != nil {
			return err
		}
	}
	file.setRun(report.StartID)
	// The time never moves back, so no span of time is counted twice.
	if now.After(file.AcceptedAt) {
		file.AcceptedAt = now
	}
	var refused error
	if !first {
		refused = file.count(report)
	}
	return errors.Join(s.save(file), refused)
}

func (s *TrafficFileStore) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Totals implements TrafficStore.
func (s *TrafficFileStore) Totals(gatewayID string) ([]sdkmetering.TrafficCounters, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.load(gatewayID)
	if err != nil {
		return nil, err
	}
	out := make([]sdkmetering.TrafficCounters, 0, len(file.Entries))
	for i := range file.Entries {
		out = append(out, file.Entries[i].Total)
	}
	return out, nil
}

func (s *TrafficFileStore) path(gatewayID string) string {
	return filepath.Join(s.root, sanitizeID(gatewayID)+".json")
}

// load reads gatewayID's record, or an empty one when it has none. A record
// that cannot be read is an error and never an empty one, which would lose
// its totals.
func (s *TrafficFileStore) load(gatewayID string) (*trafficFile, error) {
	data, err := os.ReadFile(s.path(gatewayID))
	if errors.Is(err, os.ErrNotExist) {
		return &trafficFile{GatewayID: gatewayID}, nil
	}
	if err != nil {
		return nil, err
	}
	var file trafficFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, &WrappedError{Msg: fmt.Sprintf("gateway/state: decode traffic of %s", gatewayID), Err: err}
	}
	// Two IDs can share a file name once sanitized.
	if file.GatewayID != gatewayID {
		return nil, errInvalidStateConfig{Field: "traffic.gateway_id", Reason: fmt.Sprintf("the record of %q belongs to %q", gatewayID, file.GatewayID)}
	}
	return &file, nil
}

func (s *TrafficFileStore) save(file *trafficFile) error {
	body, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	path := s.path(file.GatewayID)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// index maps each entry's key to its place in Entries.
func (f *trafficFile) index() map[trafficKey]int {
	index := make(map[trafficKey]int, len(f.Entries))
	for i := range f.Entries {
		index[trafficKeyOf(&f.Entries[i].Total)] = i
	}
	return index
}

// checkOrder refuses a report of a replaced run, or one with a value lower
// than the last of the same run.
func (f *trafficFile) checkOrder(report *TrafficReport) error {
	if slices.Contains(f.Replaced, report.StartID) {
		return &ErrTrafficLate{GatewayID: f.GatewayID, StartID: report.StartID, Replaced: true}
	}
	index := f.index()
	for i := range report.Counters {
		c := &report.Counters[i]
		if at, ok := index[trafficKeyOf(c)]; ok && f.Entries[at].Last.after(report.StartID, c) {
			return &ErrTrafficLate{GatewayID: f.GatewayID, StartID: report.StartID}
		}
	}
	return nil
}

// checkGrowth refuses a report whose growth, summed over its entries, is
// more than a link of linkRateMbps carries in elapsed.
func (f *trafficFile) checkGrowth(report *TrafficReport, linkRateMbps uint64, elapsed time.Duration) error {
	index := f.index()
	var in, out, opened, over uint64
	add := func(sum *uint64, growth uint64) {
		var carry uint64
		*sum, carry = bits.Add64(*sum, growth, 0)
		if carry != 0 {
			over, *sum = 1, math.MaxUint64
		}
	}
	for i := range report.Counters {
		c := &report.Counters[i]
		var last trafficValues
		if at, ok := index[trafficKeyOf(c)]; ok {
			last = f.Entries[at].Last.within(report.StartID)
		}
		add(&in, c.BytesIn-last.BytesIn)
		add(&out, c.BytesOut-last.BytesOut)
		add(&opened, c.ConnectionsOpened-last.ConnectionsOpened)
	}
	limit := linkBytes(linkRateMbps, elapsed)
	connections := limit / minBytesPerConnection
	if over != 0 || in > limit || out > limit || opened > connections {
		return &ErrTrafficRate{
			GatewayID: f.GatewayID, BytesIn: in, BytesOut: out, ConnectionsOpened: opened,
			MaxBytes: limit, MaxConnections: connections,
		}
	}
	return nil
}

// linkBytes is the number of bytes a link of rateMbps carries in elapsed in
// one direction: zero when elapsed is negative, and the highest uint64 when
// the number is above it.
func linkBytes(rateMbps uint64, elapsed time.Duration) uint64 {
	if elapsed <= 0 {
		return 0
	}
	// 1 Mbit/s is 125,000 bytes in 1e9 ns: one byte in 8,000 ns.
	const nanosecondsPerByte = 8_000
	hi, lo := bits.Mul64(rateMbps, uint64(elapsed))
	if hi >= nanosecondsPerByte {
		return math.MaxUint64
	}
	quotient, _ := bits.Div64(hi, lo, nanosecondsPerByte)
	return quotient
}

// setRun makes startID the current run and keeps the one before it as
// replaced.
func (f *trafficFile) setRun(startID string) {
	if f.StartID == startID {
		return
	}
	if f.StartID != "" {
		f.Replaced = append(f.Replaced, f.StartID)
		if extra := len(f.Replaced) - maxReplacedStarts; extra > 0 {
			f.Replaced = slices.Delete(f.Replaced, 0, extra)
		}
	}
	f.StartID = startID
}

// count adds report's growth to the totals. The error names the entries
// whose total would overflow, at most maxOverflowErrors of them.
func (f *trafficFile) count(report *TrafficReport) error {
	index := f.index()
	var refused []error
	for i := range report.Counters {
		c := &report.Counters[i]
		k := trafficKeyOf(c)
		at, ok := index[k]
		if !ok {
			at = len(f.Entries)
			index[k] = at
			f.Entries = append(f.Entries, trafficEntry{Total: sdkmetering.TrafficCounters{TenantID: k.tenant, Point: k.point}})
		}
		if !f.Entries[at].add(report.StartID, c) && len(refused) < maxOverflowErrors {
			refused = append(refused, &ErrTrafficOverflow{GatewayID: f.GatewayID, TenantID: k.tenant, Point: k.point})
		}
	}
	sort.Slice(f.Entries, func(i, j int) bool {
		a, b := &f.Entries[i].Total, &f.Entries[j].Total
		if a.TenantID != b.TenantID {
			return a.TenantID < b.TenantID
		}
		if a.Point.Kind != b.Point.Kind {
			return a.Point.Kind < b.Point.Kind
		}
		if a.Point.Node != b.Point.Node {
			return a.Point.Node < b.Point.Node
		}
		return a.Point.ID < b.Point.ID
	})
	return errors.Join(refused...)
}

// after reports whether v was read after c in the run startID: counters only
// grow within a run, so one lower value makes c the older reading.
func (v *trafficValues) after(startID string, c *sdkmetering.TrafficCounters) bool {
	return v.StartID == startID &&
		(c.BytesIn < v.BytesIn || c.BytesOut < v.BytesOut || c.ConnectionsOpened < v.ConnectionsOpened)
}

// within returns v when it was read in the run startID, and zero values
// otherwise: a new run counts from zero.
func (v *trafficValues) within(startID string) trafficValues {
	if v.StartID != startID {
		return trafficValues{}
	}
	return *v
}

// add counts c into the entry: its growth since the last report of the same
// run, or its full values in a new run. It reports false, and changes
// nothing, when a total would overflow.
func (e *trafficEntry) add(startID string, c *sdkmetering.TrafficCounters) bool {
	last := e.Last.within(startID)
	in, overIn := bits.Add64(e.Total.BytesIn, c.BytesIn-last.BytesIn, 0)
	out, overOut := bits.Add64(e.Total.BytesOut, c.BytesOut-last.BytesOut, 0)
	opened, overOpened := bits.Add64(e.Total.ConnectionsOpened, c.ConnectionsOpened-last.ConnectionsOpened, 0)
	if overIn|overOut|overOpened != 0 {
		return false
	}
	e.Total.BytesIn, e.Total.BytesOut, e.Total.ConnectionsOpened = in, out, opened
	// A gauge: the newest value replaces the one before it.
	e.Total.ConnectionsActive = c.ConnectionsActive
	e.Last = trafficValues{
		StartID:           startID,
		BytesIn:           c.BytesIn,
		BytesOut:          c.BytesOut,
		ConnectionsOpened: c.ConnectionsOpened,
	}
	return true
}

// ErrTrafficLate reports a traffic report read before one that was already
// counted: it has a value lower than the last of the same run, or its run was
// replaced by a newer one.
type ErrTrafficLate struct {
	GatewayID string
	StartID   string
	// Replaced is set when the run was replaced.
	Replaced bool
}

func (e *ErrTrafficLate) Error() string {
	reason := "has a value lower than the last one counted"
	if e.Replaced {
		reason = "was replaced by a newer run"
	}
	return fmt.Sprintf("gateway/state: traffic report of gateway %q refused: run %q %s", e.GatewayID, e.StartID, reason)
}

// ErrTrafficRate reports a traffic report whose growth is more than the
// gateway's link carries in the time since the last accepted report.
type ErrTrafficRate struct {
	GatewayID         string
	BytesIn           uint64
	BytesOut          uint64
	ConnectionsOpened uint64
	// MaxBytes bounds BytesIn and BytesOut each, MaxConnections bounds
	// ConnectionsOpened.
	MaxBytes       uint64
	MaxConnections uint64
}

func (e *ErrTrafficRate) Error() string {
	return fmt.Sprintf("gateway/state: traffic report of gateway %q refused: growth of %d bytes in, %d bytes out and %d connections is above the link's %d bytes and %d connections",
		e.GatewayID, e.BytesIn, e.BytesOut, e.ConnectionsOpened, e.MaxBytes, e.MaxConnections)
}

// ErrTrafficOverflow reports a traffic total that cannot grow by the
// reported amount.
type ErrTrafficOverflow struct {
	GatewayID string
	TenantID  string
	Point     sdkmetering.Point
}

func (e *ErrTrafficOverflow) Error() string {
	return fmt.Sprintf("gateway/state: traffic total of tenant %q at %s %q of gateway %q would overflow", e.TenantID, e.Point.Kind, e.Point.ID, e.GatewayID)
}
