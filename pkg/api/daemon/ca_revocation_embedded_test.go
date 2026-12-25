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

package daemon

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/issuance"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

type notRevokedCA struct{}

func (notRevokedCA) IsRevoked(*big.Int) (bool, error) { return false, nil }

// namespacedObjects reads each key in a namespace, the form the embedded
// catalog accepts.
type namespacedObjects struct {
	issuance.RevocationObjects
}

func (n namespacedObjects) GetObject(ctx context.Context, req *objectstorage.GetObjectRequest) (*objectstorage.GetObjectResponse, error) {
	return n.RevocationObjects.GetObject(ctx, &objectstorage.GetObjectRequest{Key: "docs:" + req.Key})
}

// TestIsRevoked_EmbeddedStore reads the answers of the store the daemon
// passes to the CA services, not of a fake that guesses their wording.
func TestIsRevoked_EmbeddedStore(t *testing.T) {
	ctx := context.Background()
	factory, err := quicbaas.NewFactory(quicbaas.TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, factory.Start(ctx))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, factory.Stop(stopCtx))
	})
	require.NotNil(t, factory.SDK())
	store := factory.SDK().ObjectStorage()
	serial := big.NewInt(255)

	// The catalog refuses a key without a namespace.
	revoked, err := issuance.IsRevoked(ctx, notRevokedCA{}, store, serial)
	require.NoError(t, err, "the CA's answer stands when the store cannot hold the record")
	assert.False(t, revoked)
	_, err = issuance.IsRevoked(ctx, nil, store, serial)
	var lookup *issuance.RevocationLookupError
	require.ErrorAs(t, err, &lookup, "a refused name alone establishes nothing")

	// The catalog accepts the key and has no entry for it.
	named := namespacedObjects{store}
	revoked, err = issuance.IsRevoked(ctx, nil, named, serial)
	require.NoError(t, err)
	assert.False(t, revoked)

	_, err = store.PutObject(ctx, &objectstorage.PutObjectRequest{
		Key: "docs:revocations/255.json", Value: []byte("{}"), TargetBackend: embeddedObjectBackend,
	})
	require.NoError(t, err)
	revoked, err = issuance.IsRevoked(ctx, notRevokedCA{}, named, serial)
	require.NoError(t, err)
	assert.True(t, revoked)
}
