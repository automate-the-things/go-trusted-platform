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

//go:build !opa

package store

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestService_Set_NoOPABuild_RefusesUncompiled: without the opa tag Set cannot
// compile a module, so it saves none.
func TestService_Set_NoOPABuild_RefusesUncompiled(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	_, err := svc.Set(ctx, "custom", []byte("package custom\nimport rego.v1\ndefault allow := true\n"))
	var unavailable *ErrPolicyEngineUnavailable
	require.ErrorAs(t, err, &unavailable)
	var notBuilt opa.ErrOPANotBuilt
	assert.ErrorAs(t, err, &notBuilt)

	stored, err := svc.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, stored)
}
