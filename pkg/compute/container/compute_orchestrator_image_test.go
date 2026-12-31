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

package container

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/podman"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

func TestImageFromProfile_964(t *testing.T) {
	tests := []struct {
		name         string
		model        string
		defaultImage string
		want         string
	}{
		{"model carries image", "container:image=quay.io/acme/app:1", "", "quay.io/acme/app:1"},
		{"model image ends at comma", "x86,container:image=quay.io/acme/app:2,arch=amd64", "", "quay.io/acme/app:2"},
		{"empty model image uses configured default", "container:image=", "registry.local/base:3", "registry.local/base:3"},
		{"no model image uses configured default", "generic", "registry.local/base:3", "registry.local/base:3"},
		{"nothing configured uses package default", "generic", "", defaultContainerImage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &ComputeOrchestrator{podmanConfig: &podman.PodmanConfig{DefaultImage: tt.defaultImage}}
			got := o.imageFromProfile(&entities.DeviceProfile{Model: tt.model})
			if got != tt.want {
				t.Fatalf("imageFromProfile() = %q, want %q", got, tt.want)
			}
		})
	}
}
