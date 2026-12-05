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

package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
)

func newVTEPStore(t *testing.T) *gwstate.FileStore {
	t.Helper()
	store, err := gwstate.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	snap := &gwstate.Snapshot{
		GatewayID: "gw-overlay",
		Hostname:  "gw-overlay.example.com",
		Overlay: &gwstate.OverlayState{
			Running: true,
			AdmittedVTEPs: []gwstate.AdmittedVTEPState{
				{VTEP: "192.0.2.10", DeviceID: 7, Serial: "SN-0001"},
			},
		},
	}
	if err := store.Put(snap); err != nil {
		t.Fatalf("seed %s: %v", snap.GatewayID, err)
	}
	return store
}

// The admitted-VTEP reads are outside owner Q17: the console serves no
// /admitted-vteps route, even for a gateway whose snapshot carries an
// overlay with admitted VTEPs (F10).
func TestAdmittedVTEPRoutes_AreNotServed(t *testing.T) {
	router := controlPlaneRouter(newControlPlane(newVTEPStore(t), nil))
	for _, path := range []string{
		"/api/v1/gateway/state/gw-overlay/admitted-vteps",
		"/api/v1/gateway/state/gw-overlay/admitted-vteps/192.0.2.10",
	} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
			}
		})
	}
}
