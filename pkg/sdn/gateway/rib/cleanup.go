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
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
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

// cleanup counts the deadlines as Start does, from a record that has to be
// readable, and deletes what is past them. It writes no route and prefers
// none: of two routes for one prefix, each goes at its own producer's
// deadline. What Start logs and tries again is returned here.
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
	// A failed write does not keep the routes that are past their deadline.
	errs := []error{r.record.save(), r.deleteExpiredLocked(now)}
	for _, p := range slices.Sorted(maps.Keys(r.record.entries)) {
		if e := r.record.entries[p]; !e.expired(now) {
			errs = append(errs, &ErrDeadlineToCome{Producer: p, Left: e.deadline - now})
		}
	}
	return errors.Join(errs...)
}

// deleteExpiredLocked deletes the kernel's routes and rules of every producer
// whose deadline has passed, and of every producer that is not configured,
// which has none. A failed delete does not keep the others.
func (r *RIB) deleteExpiredLocked(now time.Duration) error {
	routes, err := r.dumpRoutes()
	if err != nil {
		return err
	}
	rules, err := dump(func() ([]netlink.Rule, error) { return r.nl.RuleList(netlink.FAMILY_ALL) })
	if err != nil {
		return &ErrKernel{Operation: "list", Subject: "rules", Cause: err}
	}
	expired := func(protocol int) (Producer, bool) {
		p, ours := producerOf(protocol)
		if !ours {
			return p, false
		}
		if _, configured := r.configured[p]; !configured {
			return p, true
		}
		e, counted := r.record.entries[p]
		return p, counted && e.expired(now)
	}
	var errs []error
	// Rules go first: a rule without its table's routes sends traffic nowhere.
	for i := range rules {
		if _, gone := expired(int(rules[i].Protocol)); !gone {
			continue
		}
		if err := r.nl.RuleDel(&rules[i]); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, &ErrKernel{Operation: "delete",
				Subject: "rule from " + prefixOfNet(rules[i].Src).String(), Cause: err})
		}
	}
	for i := range routes {
		if p, gone := expired(int(routes[i].Protocol)); gone {
			key := RouteKey{Table: routes[i].Table, Prefix: prefixOf(&routes[i])}
			errs = append(errs, r.deleteRoute(key, routes[i].Priority, p))
		}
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
