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
	"maps"
	"os"
	"slices"
)

// Cleanup removes the routes and rules a stopped rib left in the kernel whose
// deadline has passed. A producer whose deadline is still to come keeps its
// own, and the error then holds an [ErrDeadlineToCome] for it. Another call
// extends no deadline. The caller makes sure that no rib runs with this
// configuration.
func Cleanup(cfg Config) error {
	r, err := New(cfg)
	if err != nil {
		return err
	}
	defer r.Close()
	return r.cleanup()
}

// cleanup is Start with a record that has to be readable, and without the
// timer: what Start logs and tries again is returned here.
func (r *RIB) cleanup() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := checkRecord(r.record.path); err != nil {
		return err
	}
	now := r.clock.now()
	if err := r.record.load(now, r.logger); err != nil {
		return err
	}
	r.record.start(now)
	// Neither failure keeps the routes that are past their deadline.
	errs := []error{r.record.save(), r.adoptLocked()}
	for _, p := range slices.Sorted(maps.Keys(r.record.entries)) {
		e := r.record.entries[p]
		if e.expired(now) {
			errs = append(errs, r.removeStaleLocked(p))
			continue
		}
		errs = append(errs, &ErrDeadlineToCome{Producer: p, Left: e.deadline - now})
	}
	return errors.Join(errs...)
}

// checkRecord refuses a record that load would replace by an empty one: that
// starts every deadline anew, and only a rib that serves its producers may.
func checkRecord(path string) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return &ErrRetentionRecord{Path: path, Op: "read", Cause: err}
	}
	var f recordFile
	if err := json.Unmarshal(data, &f); err != nil {
		return &ErrRetentionRecord{Path: path, Op: "decode", Cause: err}
	}
	for p, e := range f.Entries {
		switch e.Phase {
		case phaseInSync, phaseLost, phaseRegistered:
		default:
			return &ErrRetentionRecord{Path: path, Op: "decode",
				Cause: fmt.Errorf("producer %q has the unknown phase %q", string(p), string(e.Phase))}
		}
	}
	return nil
}
