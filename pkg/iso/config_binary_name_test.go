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

package iso

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The test of this file checks which platformd binary names are accepted.

func TestValidatePlatformdBinaryName_Coverage(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
		errMsg  string
	}{
		{
			name:    "valid platformd binary",
			path:    "/usr/bin/platformd",
			wantErr: false,
		},
		{
			name:    "platformd with prefix",
			path:    "/usr/bin/my-platformd",
			wantErr: false,
		},
		{
			name:    "platformctl is rejected",
			path:    "/usr/bin/platformctl",
			wantErr: true,
			errMsg:  "platformctl",
		},
		{
			name:    "unrelated binary is rejected",
			path:    "/usr/bin/nginx",
			wantErr: true,
			errMsg:  "does not appear to be platformd",
		},
		{
			name:    "case insensitive check for platformctl",
			path:    "/usr/bin/PlatformCtl",
			wantErr: true,
			errMsg:  "platformctl",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePlatformdBinaryName(tt.path)
			if tt.wantErr {
				require.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
