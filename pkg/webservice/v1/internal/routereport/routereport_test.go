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

package routereport

import (
	"testing"

	"github.com/gorilla/mux"
)

func TestMount_BindsOnlyWhileRegistering(t *testing.T) {
	parent := mux.NewRouter()
	other := mux.NewRouter()
	var got []string
	Mount(parent, func(service string, _ *mux.Route) { got = append(got, service) }, func(p *mux.Router) {
		if For(other) != nil {
			t.Fatal("a router that is not being mounted has a callback")
		}
		report := For(p)
		if report == nil {
			t.Fatal("no callback while mounting")
		}
		report("crypto", p.NewRoute())
	})
	if len(got) != 1 || got[0] != "crypto" {
		t.Fatalf("reported %v, want [crypto]", got)
	}
	if For(parent) != nil {
		t.Fatal("the callback outlives Mount")
	}
}

func TestMount_NilCallbackBindsNothing(t *testing.T) {
	parent := mux.NewRouter()
	called := false
	Mount(parent, nil, func(p *mux.Router) {
		called = true
		if For(p) != nil {
			t.Fatal("a nil callback is bound")
		}
	})
	if !called {
		t.Fatal("register was not called")
	}
}
