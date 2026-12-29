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

//go:build !kubernetes

package kubenet

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// TestStub_ErrNotBuilt checks that a build without the tag refuses to make a
// Reserver, also from valid inputs, and names the tag to build with.
func TestStub_ErrNotBuilt(t *testing.T) {
	plan, err := netplan.New(netplan.Environment{ID: 4}, zone.Defaults())
	require.NoError(t, err)

	r, err := NewReserver(backends.NewMemoryBackend(), plan)
	require.ErrorIs(t, err, ErrNotBuilt)
	assert.Nil(t, r)
	assert.Contains(t, err.Error(), "-tags kubernetes")
}
