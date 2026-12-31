//go:build raft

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

package quicbaas

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The embedded server answers a missing entity with a not-found that
// lookupEntity takes for a confirmed miss, also for an ID above the signed
// 64-bit range.
func TestClient_LookupEntity_EmbeddedMissIsNotFound(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()
	ctx := context.Background()

	for _, id := range []uint64{7, 1<<63 + 7} {
		data, found, err := setup.client.lookupEntity(ctx, "ProxyPool", id, 0)
		require.NoError(t, err, "id %d", id)
		assert.False(t, found)
		assert.Nil(t, data)
	}
}
