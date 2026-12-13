//go:build raft

// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package quicbaas

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClient_GuardedCreate_Embedded: on an embedded service, whose transport
// serves no ParameterStore, the app's client still creates a key once,
// releases it (an absent key included), and creates it again after release.
func TestClient_GuardedCreate_Embedded(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()
	ctx := context.Background()
	c := setup.client
	const key = "/gtp/device/profiles/7109/ek-first-use"

	require.NoError(t, c.ReleaseGuarded(ctx, "/gtp/test/absent"), "releasing an absent key")

	for round := 0; round < 3; round++ {
		created, err := c.PutIfAbsent(ctx, key, []byte("a"))
		require.NoError(t, err)
		assert.True(t, created, "round %d: the first create claims", round)

		created, err = c.PutIfAbsent(ctx, key, []byte("b"))
		require.NoError(t, err)
		assert.False(t, created, "round %d: a second create is refused", round)

		require.NoError(t, c.ReleaseGuarded(ctx, key))
	}
}
