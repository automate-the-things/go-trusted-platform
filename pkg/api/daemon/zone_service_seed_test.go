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
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// TestZoneServiceEnvironment_NumbersTheBuiltinZones numbers the zone service
// from the configured environment; at start it holds only the built-in zones.
func TestZoneServiceEnvironment_NumbersTheBuiltinZones(t *testing.T) {
	a := &app.App{SDNConfig: &sdn.Config{Enabled: true, Environment: &netplan.Environment{ID: 4}}}
	env := zoneServiceEnvironment(a)
	if env == nil || env.ID != 4 {
		t.Fatalf("environment %v, want 4", env)
	}
	svc, err := gateway.NewZoneService(env)
	if err != nil {
		t.Fatalf("NewZoneService: %v", err)
	}
	recs, err := svc.List(context.Background(), "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(recs) != len(zone.Defaults()) {
		t.Fatalf("%d zones, want the %d built-ins", len(recs), len(zone.Defaults()))
	}
	for _, r := range recs {
		if !zone.IsBuiltin(r.Config.Name) {
			t.Errorf("zone %s is not a built-in", r.Config.Name)
		}
		if r.Numbering == nil {
			t.Errorf("zone %s has no numbering", r.Config.Name)
		}
	}
}

// TestZoneServiceEnvironment_DisabledOrAbsent yields no environment.
func TestZoneServiceEnvironment_DisabledOrAbsent(t *testing.T) {
	for _, a := range []*app.App{nil, {}, {SDNConfig: &sdn.Config{Enabled: false, Environment: &netplan.Environment{ID: 4}}}} {
		if env := zoneServiceEnvironment(a); env != nil {
			t.Fatalf("want no environment, got %v", env)
		}
	}
}
