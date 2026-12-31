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

package zone

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestSamePortClasses compares port classes as multisets.
func TestSamePortClasses(t *testing.T) {
	tests := []struct {
		name string
		a, b []PortClass
		want bool
	}{
		{"both empty", nil, nil, true},
		{"reordered", []PortClass{PortClassGateway, PortClassHypervisor}, []PortClass{PortClassHypervisor, PortClassGateway}, true},
		{"different length", []PortClass{PortClassGateway}, []PortClass{PortClassGateway, PortClassHypervisor}, false},
		{"same length, different classes", []PortClass{PortClassGateway, PortClassGateway}, []PortClass{PortClassGateway, PortClassHypervisor}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, samePortClasses(tt.a, tt.b))
		})
	}
}
