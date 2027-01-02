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
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/mocks"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// helper to create a service with mock DAO backed by in-memory storage.
func createServiceWithMockDAO(t *testing.T, tenantID string) (*Service, *mocks.MockZoneDAO) {
	t.Helper()
	logger := logging.DefaultLogger()
	mockStorage := quicbaas.NewMockStorage()
	err := mockStorage.Start(context.Background())
	require.NoError(t, err)
	ds := NewDatastore(mockStorage, logger)

	svcParams := &Params{
		TenantID:  tenantID,
		Config:    &Config{Logger: logger},
		Datastore: ds,
	}
	svc, err := NewService(svcParams)
	require.NoError(t, err)

	// Replace zoneDAO with a mock so we can control behavior
	mockDAO := mocks.NewMockZoneDAO()
	svc.zoneDAO = mockDAO
	return svc, mockDAO
}

func TestCoverage_Service_ListZones_Success(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zone := &entities.Zone{
		ID:       util.NewID([]byte("example.com.")),
		Name:     "example.com.",
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	// Override ForEachPageFunc to return zones directly, avoiding 0-based page bug in mock
	mockDAO.ForEachPageFunc = func(_ context.Context, _ datastore.PageQuery, fn datastore.PagerFunc[*entities.Zone]) error {
		return fn(datastore.PageResult[*entities.Zone]{
			Entities: []*entities.Zone{zone},
			Total:    1,
		})
	}

	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	assert.Len(t, zones, 1)
	assert.Equal(t, "example.com.", zones[0].Name)
}

func TestCoverage_Service_ListZones_MissingTenantContext(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "")
	ctx := context.Background()

	_, err := svc.ListZones(ctx)
	assert.ErrorIs(t, err, ErrMissingTenantContext)
}

func TestCoverage_Service_ListZones_FiltersOtherTenants(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zone := &entities.Zone{
		ID:       util.NewID([]byte("other.com.")),
		Name:     "other.com.",
		TenantID: "tenant-2",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	// Override ForEachPageFunc to return the zone so tenant filtering is exercised
	mockDAO.ForEachPageFunc = func(_ context.Context, _ datastore.PageQuery, fn datastore.PagerFunc[*entities.Zone]) error {
		return fn(datastore.PageResult[*entities.Zone]{
			Entities: []*entities.Zone{zone},
			Total:    1,
		})
	}

	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	assert.Len(t, zones, 0)
}

func TestCoverage_Service_SignZone_DNSSECNotEnabled(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "tenant-1")

	zone := &entities.Zone{
		Name:     "example.com.",
		TenantID: "tenant-1",
	}

	err := svc.SignZone(zone)
	assert.ErrorIs(t, err, ErrDNSSECNotEnabled)
}

func TestCoverage_Service_Save_MissingTenantContext(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "")
	ctx := context.Background()

	zone := &entities.Zone{Name: "example.com.", TTL: 3600}
	err := svc.Save(ctx, zone)
	assert.ErrorIs(t, err, ErrMissingTenantContext)
}

func TestCoverage_Service_Save_UnauthorizedAccess(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zone := &entities.Zone{
		Name:     "example.com.",
		TenantID: "other-tenant",
		TTL:      3600,
	}
	err := svc.Save(ctx, zone)
	assert.ErrorIs(t, err, ErrUnauthorizedZoneAccess)
}

func TestCoverage_Service_SaveAndSign_MissingTenantContext(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "")
	ctx := context.Background()

	zone := &entities.Zone{Name: "example.com.", TTL: 3600}
	err := svc.SaveAndSign(ctx, zone)
	assert.ErrorIs(t, err, ErrMissingTenantContext)
}

func TestCoverage_Service_SaveAndSign_UnauthorizedAccess(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zone := &entities.Zone{
		Name:     "example.com.",
		TenantID: "other-tenant",
		TTL:      3600,
	}
	err := svc.SaveAndSign(ctx, zone)
	assert.ErrorIs(t, err, ErrUnauthorizedZoneAccess)
}

func TestCoverage_Service_Delete_UnauthorizedAccess(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zone := &entities.Zone{
		Name:     "example.com.",
		TenantID: "other-tenant",
		TTL:      3600,
	}
	err := svc.Delete(ctx, zone)
	assert.ErrorIs(t, err, ErrUnauthorizedZoneAccess)
}

func TestCoverage_Service_CreateZone(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	err := svc.CreateZone(ctx, "newzone.com.")
	require.NoError(t, err)
	assert.Equal(t, 1, mockDAO.ZoneCount())
}

func TestCoverage_Service_DeleteZone_Success(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	err := svc.DeleteZone(ctx, zoneName)
	require.NoError(t, err)
	assert.Equal(t, 0, mockDAO.ZoneCount())
}

func TestCoverage_Service_DeleteZone_NotFound(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	err := svc.DeleteZone(ctx, "nonexistent.com.")
	assert.Error(t, err)
}

func TestCoverage_Service_SaveAndSign_Success(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zone := &entities.Zone{
		Name:     "example.com.",
		TenantID: "tenant-1",
		TTL:      3600,
	}

	storeBareZone(t, svc, zone)
	err := svc.SaveAndSign(ctx, zone)
	require.NoError(t, err)
	assert.Equal(t, 1, mockDAO.ZoneCount())
}

func TestCoverage_Service_Save_WithDNSSEC(t *testing.T) {
	logger := logging.DefaultLogger()
	mockStorage := quicbaas.NewMockStorage()
	err := mockStorage.Start(context.Background())
	require.NoError(t, err)
	ds := NewDatastore(mockStorage, logger)

	store := NewMockKeyStore()
	svcParams := &Params{
		TenantID: "tenant-1",
		Config: &Config{
			Logger: logger,
			DNSSEC: &DNSSECConfig{
				Enabled: true,
				DefaultKey: &common.KeyConfig{
					KeyAlgorithm: "ECDSA",
					ECCConfig:    &common.ECCConfig{Curve: "P-256"},
				},
				SignatureExpiry: "30d",
				NSECMode:        "nsec",
			},
		},
		Datastore:      ds,
		DNSSECKeyStore: store,
	}

	svc, err := NewService(svcParams)
	require.NoError(t, err)

	mockDAO := mocks.NewMockZoneDAO()
	svc.zoneDAO = mockDAO

	ctx := context.Background()
	zone := createTestZone()
	zone.TenantID = "tenant-1"

	storeBareZone(t, svc, zone)
	err = svc.Save(ctx, zone)
	require.NoError(t, err)

	// Zone should have DNSSEC records after save
	assert.Greater(t, len(zone.RecordSet.DNSKEYRecords), 0)
}

func TestCoverage_Service_SaveAndSign_WithDNSSEC(t *testing.T) {
	logger := logging.DefaultLogger()
	mockStorage := quicbaas.NewMockStorage()
	err := mockStorage.Start(context.Background())
	require.NoError(t, err)
	ds := NewDatastore(mockStorage, logger)

	store := NewMockKeyStore()
	svcParams := &Params{
		TenantID: "tenant-1",
		Config: &Config{
			Logger: logger,
			DNSSEC: &DNSSECConfig{
				Enabled: true,
				DefaultKey: &common.KeyConfig{
					KeyAlgorithm: "ECDSA",
					ECCConfig:    &common.ECCConfig{Curve: "P-256"},
				},
				SignatureExpiry: "30d",
				NSECMode:        "nsec",
			},
		},
		Datastore:      ds,
		DNSSECKeyStore: store,
	}

	svc, err := NewService(svcParams)
	require.NoError(t, err)

	mockDAO := mocks.NewMockZoneDAO()
	svc.zoneDAO = mockDAO

	ctx := context.Background()
	zone := createTestZone()
	zone.TenantID = "tenant-1"

	storeBareZone(t, svc, zone)
	err = svc.SaveAndSign(ctx, zone)
	require.NoError(t, err)

	assert.Greater(t, len(zone.RecordSet.DNSKEYRecords), 0)
}
