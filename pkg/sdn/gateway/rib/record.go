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

package rib

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// The retention record says how long rib keeps the routes of a producer that
// is not in sync. Every anchor and deadline in it is a CLOCK_BOOTTIME instant,
// so neither a restart of rib nor a change of the wall clock moves one.

const (
	// DefaultRestartTime is how long a lost producer has to register again.
	DefaultRestartTime = 120 * time.Second
	// DefaultSelectionDeferral and DefaultSelectionAllowance add up to how
	// long a producer that registered has to end its sync.
	DefaultSelectionDeferral  = 360 * time.Second
	DefaultSelectionAllowance = 60 * time.Second
)

// phase says where a producer is between a loss and its next EndOfSync.
type phase string

const (
	// phaseInSync has no deadline.
	phaseInSync phase = "in-sync"
	// phaseLost runs from the loss to the recovery deadline.
	phaseLost phase = "lost"
	// phaseRegistered runs from the registration to the convergence deadline.
	phaseRegistered phase = "registered"
)

// retention is one producer's entry. Anchor and deadline are zero in sync.
type retention struct {
	phase    phase
	anchor   time.Duration
	deadline time.Duration
}

// expired reports whether the entry's deadline has passed.
func (e retention) expired(now time.Duration) bool {
	return e.phase != phaseInSync && e.deadline <= now
}

// recordFile is the persisted form; instants are microseconds.
type recordFile struct {
	Entries map[Producer]recordEntry `json:"entries"`
}

type recordEntry struct {
	Phase        phase `json:"phase"`
	AnchorUsec   int64 `json:"anchor_usec"`
	DeadlineUsec int64 `json:"deadline_usec"`
}

// record is the retention record. It reads no clock: each transition takes
// the instant of its event. The caller holds the RIB's lock.
type record struct {
	// path is the record's file; an empty one keeps the record in memory.
	path      string
	producers map[Producer]ProducerConfig
	entries   map[Producer]retention
	// unsaved is set while the file does not hold the entries.
	unsaved bool
}

func newRecord(path string, producers map[Producer]ProducerConfig) *record {
	return &record{path: path, producers: producers, entries: map[Producer]retention{}}
}

// load reads the file. A missing one is an empty record, as after a boot, and
// so is one that does not decode: its producers are lost at this start. An
// entry of a producer that is not configured is dropped.
func (r *record) load(now time.Duration, logger *slog.Logger) error {
	if r.path == "" {
		return nil
	}
	data, err := os.ReadFile(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return &ErrRetentionRecord{Path: r.path, Op: "read", Cause: err}
	}
	var f recordFile
	if err := json.Unmarshal(data, &f); err != nil {
		logger.Error("rib: retention record not usable, every producer counts as lost now",
			slog.Any("error", &ErrRetentionRecord{Path: r.path, Op: "decode", Cause: err}))
		return nil
	}
	clear(r.entries)
	for p, stored := range f.Entries {
		if _, ok := r.producers[p]; !ok {
			continue
		}
		e := retention{
			phase:    stored.Phase,
			anchor:   time.Duration(stored.AnchorUsec) * time.Microsecond,
			deadline: time.Duration(stored.DeadlineUsec) * time.Microsecond,
		}
		// The configured bounds may be shorter than when the entry was
		// written. A longer one does not extend a deadline in force.
		switch e.phase {
		case phaseLost:
			e.deadline = min(e.deadline, e.anchor+r.producers[p].RestartTime)
		case phaseRegistered:
			e.deadline = min(e.deadline, e.anchor+r.producers[p].convergence())
		case phaseInSync:
		default:
			logger.Error("rib: retention record has an unknown phase, the producer counts as lost now",
				slog.String("producer", string(p)), slog.String("phase", string(e.phase)))
			continue
		}
		if e.anchor > now {
			// Another boot wrote it.
			logger.Warn("rib: retention record is from another boot, the producer counts as lost now",
				slog.String("producer", string(p)))
			continue
		}
		r.entries[p] = e
	}
	return nil
}

// start is the first act of a rib: every producer in sync, or without an
// entry, is lost now. One already lost or registered keeps its anchor.
func (r *record) start(now time.Duration) {
	for p := range r.producers {
		if e, ok := r.entries[p]; !ok || e.phase == phaseInSync {
			r.lose(p, now)
		}
	}
}

func (r *record) lose(p Producer, now time.Duration) {
	r.set(p, retention{phase: phaseLost, anchor: now, deadline: now + r.producers[p].RestartTime})
}

// register opens the time to converge. A producer that is registered already
// keeps its anchor, whichever rib it registers with.
func (r *record) register(p Producer, now time.Duration) {
	if r.entries[p].phase != phaseRegistered {
		r.set(p, retention{phase: phaseRegistered, anchor: now, deadline: now + r.producers[p].convergence()})
	}
}

func (r *record) set(p Producer, e retention) {
	if old, ok := r.entries[p]; !ok || old != e {
		r.entries[p] = e
		r.unsaved = true
	}
}

// save writes the record beside its file and renames it into place, so a
// reader finds the old record or the new one.
func (r *record) save() error {
	if !r.unsaved || r.path == "" {
		return nil
	}
	f := recordFile{Entries: make(map[Producer]recordEntry, len(r.entries))}
	for p, e := range r.entries {
		f.Entries[p] = recordEntry{Phase: e.phase, AnchorUsec: e.anchor.Microseconds(), DeadlineUsec: e.deadline.Microseconds()}
	}
	data, err := json.Marshal(f)
	if err != nil {
		return &ErrRetentionRecord{Path: r.path, Op: "encode", Cause: err}
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.path), "."+filepath.Base(r.path)+".*")
	if err != nil {
		return &ErrRetentionRecord{Path: r.path, Op: "create", Cause: err}
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), r.path)
	}
	if err != nil {
		return &ErrRetentionRecord{Path: r.path, Op: "write", Cause: errors.Join(err, os.Remove(tmp.Name()))}
	}
	r.unsaved = false
	return nil
}

// clock is the time rib keeps its deadlines on; tests replace it.
type clock interface {
	// now is the CLOCK_BOOTTIME instant, in whole microseconds.
	now() time.Duration
	// after calls f once d has passed, unless stop is called first.
	after(d time.Duration, f func()) (stop func())
}

type bootClock struct{}

// newBootClock reads the clock once: a kernel that has it does not fail later.
func newBootClock() (bootClock, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return bootClock{}, fmt.Errorf("rib: read the boot clock: %w", err)
	}
	return bootClock{}, nil
}

func (bootClock) now() time.Duration {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) // newBootClock proved it readable
	return time.Duration(ts.Nano()).Truncate(time.Microsecond)
}

func (bootClock) after(d time.Duration, f func()) func() {
	t := time.AfterFunc(d, f)
	return func() { t.Stop() }
}
