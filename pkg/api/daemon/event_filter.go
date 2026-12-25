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

package daemon

import (
	"slices"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// eventRequested reports whether event passes every filter req sets. An
// unset filter passes everything. min_severity is repeated in the request;
// the lowest severity listed is the floor.
func eventRequested(req *platformv1.StreamEventsRequest, event *platformv1.Event) bool {
	if types := req.GetTypes(); len(types) > 0 && !slices.Contains(types, event.GetType()) {
		return false
	}
	if floors := req.GetMinSeverity(); len(floors) > 0 && event.GetSeverity() < slices.Min(floors) {
		return false
	}
	if sources := req.GetSources(); len(sources) > 0 && !slices.Contains(sources, event.GetSource()) {
		return false
	}
	since := req.GetSince()
	return since == nil || !event.GetTimestamp().AsTime().Before(since.AsTime())
}
