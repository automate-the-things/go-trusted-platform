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

package commands

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
	policystore "github.com/jeremyhahn/go-trusted-platform/pkg/policy/store"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// testPortDecider is the port decider of the tests that build a
// policy.Engine: the embedded sdn_port policy. A build without the opa tag
// has no engine to decide with, so those tests skip.
func testPortDecider(t *testing.T) policy.PortDecider {
	t.Helper()
	d, err := policy.NewEmbeddedPortDecider(context.Background())
	if errors.As(err, new(opa.ErrOPANotBuilt)) {
		t.Skip("the SDN port decision needs the opa build tag")
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// Without a platform store the port decider is the embedded policy: a
// certificate without a tenant is denied.
func TestNewSDNPortDecider_NoStoreIsEmbedded(t *testing.T) {
	testPortDecider(t) // skips a build without opa
	d, err := newSDNPortDecider(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.Close() })

	dec, err := d.DecidePort(context.Background(), policy.PortEvidence{})
	require.NoError(t, err)
	assert.False(t, dec.Allowed)
}

// With a platform store the policy store is the engine's source: a stored
// sdn_port module is the decision (#2612).
func TestNewSDNPortDecider_StoreIsTheSource(t *testing.T) {
	testPortDecider(t) // skips a build without opa
	ctx := context.Background()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	store, err := policystore.NewService(storage, nil)
	require.NoError(t, err)
	_, err = store.Set(ctx, policy.SDNPortPolicy,
		[]byte("package sdn.port\n\nimport rego.v1\n\nallow := true\n\nviolations := set()\n"))
	require.NoError(t, err)

	d, err := newSDNPortDecider(ctx, storage)
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.Close() })

	dec, err := d.DecidePort(ctx, policy.PortEvidence{})
	require.NoError(t, err)
	assert.True(t, dec.Allowed, "the stored module overrides the embedded one")
}
