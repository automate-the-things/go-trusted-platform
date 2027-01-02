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

package dns

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/mocks"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoverage_IsNotFoundError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{"nil error", nil, false},
		{"ErrNotFound type", quicbaas.ErrNotFound{EntityType: "zone"}, true},
		{"ErrNotFoundByIndex type", quicbaas.ErrNotFoundByIndex{EntityType: "zone", IndexField: "name"}, true},
		{"string contains not found", errors.New("entity not found in store"), true},
		{"unrelated error", errors.New("connection refused"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isNotFoundError(tt.err)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestCoverage_Plugin_Save_NilZoneDAO(t *testing.T) {
	origDAO := zoneDAO
	defer func() { zoneDAO = origDAO }()

	zoneDAO = nil

	ctx := context.Background()
	zone := &entities.Zone{Name: "test.com.", TTL: 3600}

	err := Save(ctx, zone)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "zone DAO not initialized")
}

func TestCoverage_Plugin_Save_Success(t *testing.T) {
	origDAO := zoneDAO
	origConfig := Configuration
	origKeyStore := KeyStore
	origAdapter := XKMSAdapter
	defer func() {
		zoneDAO = origDAO
		Configuration = origConfig
		KeyStore = origKeyStore
		XKMSAdapter = origAdapter
	}()

	// No DNSSEC
	Configuration = nil
	KeyStore = nil
	XKMSAdapter = nil

	mockDAO := mocks.NewMockZoneDAO()
	zoneDAO = mockDAO

	ctx := context.Background()
	seedPluginZone(t, mockDAO, util.NewID([]byte("test.com.")), "test.com.")
	zone := &entities.Zone{Name: "test.com.", TTL: 3600}

	err := Save(ctx, zone)
	require.NoError(t, err)
	assert.NotEqual(t, uint64(0), zone.ID) // ID should be assigned
}

func TestCoverage_Plugin_Save_AssignsIDWhenZero(t *testing.T) {
	origDAO := zoneDAO
	origConfig := Configuration
	defer func() {
		zoneDAO = origDAO
		Configuration = origConfig
	}()

	Configuration = nil
	mockDAO := mocks.NewMockZoneDAO()
	zoneDAO = mockDAO

	ctx := context.Background()
	seedPluginZone(t, mockDAO, util.NewID([]byte("assign-id.com.")), "assign-id.com.")
	zone := &entities.Zone{ID: 0, Name: "assign-id.com.", TTL: 3600}

	err := Save(ctx, zone)
	require.NoError(t, err)
	assert.Equal(t, util.NewID([]byte("assign-id.com.")), zone.ID)
}

func TestCoverage_Plugin_Save_PreservesExistingID(t *testing.T) {
	origDAO := zoneDAO
	origConfig := Configuration
	defer func() {
		zoneDAO = origDAO
		Configuration = origConfig
	}()

	Configuration = nil
	mockDAO := mocks.NewMockZoneDAO()
	zoneDAO = mockDAO

	ctx := context.Background()
	seedPluginZone(t, mockDAO, 42, "has-id.com.")
	zone := &entities.Zone{ID: 42, Name: "has-id.com.", TTL: 3600}

	err := Save(ctx, zone)
	require.NoError(t, err)
	assert.Equal(t, uint64(42), zone.ID)
}

func TestCoverage_Plugin_Save_DAOError(t *testing.T) {
	origDAO := zoneDAO
	origConfig := Configuration
	defer func() {
		zoneDAO = origDAO
		Configuration = origConfig
	}()

	Configuration = nil
	mockDAO := mocks.NewMockZoneDAO()
	seedPluginZone(t, mockDAO, util.NewID([]byte("fail.com.")), "fail.com.")
	mockDAO.SaveFunc = func(_ context.Context, _ *entities.Zone) error {
		return mocks.ErrMockSave
	}
	zoneDAO = mockDAO

	ctx := context.Background()
	zone := &entities.Zone{Name: "fail.com.", TTL: 3600}

	err := Save(ctx, zone)
	assert.ErrorIs(t, err, mocks.ErrMockSave)
	assert.Contains(t, err.Error(), "failed to save zone")
}

// seedPluginZone stores the zone a test of Save replaces.
func seedPluginZone(t *testing.T, zones *mocks.MockZoneDAO, id uint64, name string) {
	t.Helper()
	require.NoError(t, zones.Save(context.Background(), &entities.Zone{ID: id, Name: name, TTL: 3600}))
}
