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

package tenant

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newFeatureManager builds a manager over the given barrier and DEK clients.
func newFeatureManager(barrier TenantBarrierClient, dek TenantDEKClient, isolation bool) (*Manager, error) {
	iamClient := newMockIAMClient()
	cfg := DefaultConfig()
	cfg.EnableDEKIsolation = isolation
	return NewManager(&ManagerConfig{
		IAMTenantClient:     iamClient,
		IAMRoleClient:       iamClient,
		TenantBarrierClient: barrier,
		DEKClient:           dek,
		Config:              cfg,
		Logger:              newTestLogger(),
	})
}

func TestManager_BarrierConfigured(t *testing.T) {
	for name, tc := range map[string]struct {
		client TenantBarrierClient
		want   bool
	}{
		"no client":          {nil, false},
		"nil pointer client": {(*testBarrierClient)(nil), false},
		"client":             {newTestBarrierClient(), true},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := newFeatureManager(tc.client, nil, false)
			require.NoError(t, err)
			assert.Equal(t, tc.want, m.BarrierConfigured())
			if tc.want {
				return
			}
			// What is reported not configured is refused, with a typed error.
			_, err = m.TenantBarrierStatus(context.Background(), "tenant-a")
			assert.Equal(t, ErrBarrierNotSupported{Operation: "TenantBarrierStatus"}, err)
		})
	}
	assert.False(t, (*Manager)(nil).BarrierConfigured(), "no manager serves no barrier")
}

func TestManager_TenantKeyConfigured(t *testing.T) {
	for name, tc := range map[string]struct {
		client    TenantDEKClient
		isolation bool
		want      bool
	}{
		"isolation off, no client":          {nil, false, false},
		"isolation off, nil pointer client": {(*mockDEKClient)(nil), false, false},
		"isolation off, client":             {newMockDEKClient(), false, false},
		"isolation on, client":              {newMockDEKClient(), true, true},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := newFeatureManager(nil, tc.client, tc.isolation)
			require.NoError(t, err)
			assert.Equal(t, tc.want, m.TenantKeyConfigured())
			if tc.want {
				return
			}
			_, err = m.GetTenantDEKStatus(context.Background(), "tenant-a")
			assert.Equal(t, ErrInvalidRequest{Reason: "DEK isolation is not enabled"}, err)
		})
	}
	t.Run("isolation on, nil pointer client", func(t *testing.T) {
		_, err := newFeatureManager(nil, (*mockDEKClient)(nil), true)
		assert.Equal(t, ErrInvalidRequest{Reason: "DEK client is required when EnableDEKIsolation is true"}, err)
	})
	assert.False(t, (*Manager)(nil).TenantKeyConfigured(), "no manager serves no tenant key")
}
