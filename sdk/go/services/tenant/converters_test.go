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

package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestCreateParamsToProto_CarriesIsolationClass(t *testing.T) {
	for class, want := range map[IsolationClass]platformv1.TenantIsolationClass{
		"":                             platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED,
		IsolationClassSharedNetwork:    platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK,
		IsolationClassDedicatedCluster: platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER,
	} {
		req, err := createParamsToProto(&CreateParams{Name: "acme", IsolationClass: class})
		if err != nil {
			t.Fatalf("%q: %v", class, err)
		}
		if req.GetIsolationClass() != want {
			t.Errorf("%q: class = %v, want %v", class, req.GetIsolationClass(), want)
		}
	}
}

// TestCreateDomain_RefusesAnUnknownIsolationClass refuses the word with a typed
// error before anything is sent: the client here has no connection to send on.
func TestCreateDomain_RefusesAnUnknownIsolationClass(t *testing.T) {
	_, err := (&Client{}).CreateDomain(context.Background(), &CreateParams{Name: "acme", IsolationClass: "shared"})
	var unknown errUnknownIsolationClass
	if !errors.As(err, &unknown) || unknown.class != "shared" {
		t.Fatalf("err = %v, want errUnknownIsolationClass for the word", err)
	}
}

// TestTenantFromProto_CarriesVRF checks the VRF of a converted tenant, and that
// a tenant without one encodes to JSON with no vrf key.
func TestTenantFromProto_CarriesVRF(t *testing.T) {
	with := tenantFromProto(&platformv1.Tenant{Id: "t-1", Vrf: &platformv1.TenantVRF{Name: "vrf-acme", L3Vni: 50001}})
	if with.VRF == nil || *with.VRF != (VRF{Name: "vrf-acme", L3VNI: 50001}) {
		t.Errorf("VRF = %+v, want vrf-acme with L3VNI 50001", with.VRF)
	}
	raw, err := json.Marshal(with)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"vrf":{"name":"vrf-acme","l3vni":50001}`) {
		t.Errorf("JSON = %s, want the vrf object", raw)
	}

	without := tenantFromProto(&platformv1.Tenant{Id: "t-2"})
	if without.VRF != nil {
		t.Errorf("VRF = %+v, want nil", without.VRF)
	}
	if raw, err = json.Marshal(without); err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if strings.Contains(string(raw), "vrf") {
		t.Errorf("JSON = %s, want no vrf key", raw)
	}
}

func TestTenantFromProto_CarriesIsolationClass(t *testing.T) {
	tests := []struct {
		name  string
		class platformv1.TenantIsolationClass
		want  IsolationClass
	}{
		{"shared-network", platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK, "shared-network"},
		{"dedicated-cluster", platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER, "dedicated-cluster"},
		{"no class", platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED, ""},
		{"unknown value", platformv1.TenantIsolationClass(99), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tenantFromProto(&platformv1.Tenant{Id: "t-1", IsolationClass: tt.class})
			if got.ID != "t-1" {
				t.Errorf("ID = %q, want t-1", got.ID)
			}
			if got.IsolationClass != tt.want {
				t.Errorf("IsolationClass = %q, want %q", got.IsolationClass, tt.want)
			}
		})
	}
}
