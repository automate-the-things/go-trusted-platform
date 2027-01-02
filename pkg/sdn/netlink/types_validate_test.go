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

package netlink

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTAPConfig_Validate_BoundaryConditions tests validation boundary conditions
func TestTAPConfig_Validate_BoundaryConditions(t *testing.T) {
	tests := []struct {
		name    string
		config  *TAPConfig
		wantErr bool
	}{
		{
			name: "single char name",
			config: &TAPConfig{
				Name: "a",
			},
			wantErr: false,
		},
		{
			name: "two char name",
			config: &TAPConfig{
				Name: "ab",
			},
			wantErr: false,
		},
		{
			name: "14 char name",
			config: &TAPConfig{
				Name: "12345678901234",
			},
			wantErr: false,
		},
		{
			name: "exactly 15 char name - max valid",
			config: &TAPConfig{
				Name: "123456789012345",
			},
			wantErr: false,
		},
		{
			name: "exactly 16 char name - min invalid",
			config: &TAPConfig{
				Name: "1234567890123456",
			},
			wantErr: true,
		},
		{
			name: "17 char name",
			config: &TAPConfig{
				Name: "12345678901234567",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestLinkState_Constants tests LinkState constant values
func TestLinkState_Constants(t *testing.T) {
	assert.Equal(t, LinkState("up"), LinkStateUp)
	assert.Equal(t, LinkState("down"), LinkStateDown)
	assert.Equal(t, LinkState("unknown"), LinkStateUnknown)
}
