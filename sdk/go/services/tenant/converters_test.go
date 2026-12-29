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
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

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
