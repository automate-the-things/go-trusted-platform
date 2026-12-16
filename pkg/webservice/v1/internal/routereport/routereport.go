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

// Package routereport carries, from the webservice to a REST router it
// mounts, the callback that records each route the router mounts
// unavailable (its backing client is nil, so it answers 503). The
// webservice's capability listing reports those routes disabled.
//
// The package is internal to pkg/webservice/v1: a router's public entry
// point stays RegisterRoutes(parent), and no public API hands out the
// *mux.Route values it mounts.
package routereport

import (
	"sync"

	"github.com/gorilla/mux"
)

// Unavailable is called with the service name of a nil backing client and
// one route that answers 503 because of it.
type Unavailable func(service string, route *mux.Route)

// hooks maps the parent router of a Mount in progress to its callback.
var hooks sync.Map // *mux.Router -> Unavailable

// Mount calls register(parent) with unavailable bound to parent for the
// duration of the call: a router that registers on parent reports its
// unavailable routes through For(parent). The binding is removed when
// register returns, so a route is reported only while it is mounted.
func Mount(parent *mux.Router, unavailable Unavailable, register func(parent *mux.Router)) {
	if unavailable != nil {
		hooks.Store(parent, unavailable)
		defer hooks.Delete(parent)
	}
	register(parent)
}

// For returns the callback bound to parent by a Mount in progress, or nil
// when parent is being mounted by any other caller.
func For(parent *mux.Router) Unavailable {
	v, ok := hooks.Load(parent)
	if !ok {
		return nil
	}
	fn, _ := v.(Unavailable)
	return fn
}
