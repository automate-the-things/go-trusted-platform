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

// A lookup of an absent entity on the real embedded server is a miss, not a
// failed lookup. go-quicbaas v0.16.2 answers it with a NOT_FOUND QBError
// naming the type and the ID; when isEntityMiss did not recognise that form,
// every first write of a natural-keyed entity (the proxy store's seeding of
// the control-plane pools at platformd start) failed.
func TestClient_LookupEntity_EmbeddedMissIsNotFound(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()

	data, found, err := setup.client.lookupEntity(context.Background(), "ProxyPool", 8563519603312131285, 0)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Nil(t, data)
}
