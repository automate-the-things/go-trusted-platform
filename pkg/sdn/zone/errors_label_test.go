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

// TestIsDNSLabelSafe accepts lowercase RFC 1123 labels only.
func TestIsDNSLabelSafe(t *testing.T) {
	tests := []struct {
		label string
		want  bool
	}{
		{"", false},
		{"lab", true},
		{"lab-2", true},
		{"-lab", false},
		{"lab-", false},
		{"la_b", false},
		{"Lab", false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, isDNSLabelSafe(tt.label), "label %q", tt.label)
	}
}
