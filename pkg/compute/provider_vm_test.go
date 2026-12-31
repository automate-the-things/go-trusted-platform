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

package compute

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCov964_ApplyLocalQEMUDefaultsFollowsHost(t *testing.T) {
	got := &OrchestratorConfig{}
	want := &OrchestratorConfig{}

	gotErr := got.ApplyLocalQEMUDefaults()
	wantErr := want.applyLocalQEMUDefaults(runtime.GOARCH)

	assert.Equal(t, wantErr, gotErr)
	assert.Equal(t, want, got)
	assert.Equal(t, ComputeTypeVM, got.Type)
}
