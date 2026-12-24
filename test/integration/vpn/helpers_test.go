// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

//go:build integration

package vpn

import (
	"errors"
	"testing"
)

// TestIsNoControlPlane_OnlyTheMissingControlPlane: the tenant scope fixture
// skips on this answer alone, so a refused or failed call on a node that runs
// the control plane must not match it.
func TestIsNoControlPlane_OnlyTheMissingControlPlane(t *testing.T) {
	cases := map[string]bool{
		"rpc error: code = Unavailable desc = the vpn control plane is not configured on this node": true,
		"rpc error: code = Unavailable desc = vpn: store unavailable: list":                         false,
		"rpc error: code = Unavailable desc = vpn: the policy engine is unavailable: boom":          false,
		"rpc error: code = PermissionDenied desc = caller is bound to another tenant":               false,
		"exec: platformctl: 503 Service Unavailable":                                                false,
	}
	for msg, want := range cases {
		if got := IsNoControlPlane(errors.New(msg)); got != want {
			t.Errorf("IsNoControlPlane(%q) = %v, want %v", msg, got, want)
		}
	}
	if IsNoControlPlane(nil) {
		t.Error("IsNoControlPlane(nil) = true, want false")
	}
}
