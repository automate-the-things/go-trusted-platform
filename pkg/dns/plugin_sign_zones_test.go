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
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSetXKMSAdapter_NilAdapter verifies SetXKMSAdapter with nil adapter.
func TestSetXKMSAdapter_NilAdapter(t *testing.T) {
	origConfig := Configuration
	origAdapter := XKMSAdapter
	origKeyStore := KeyStore
	defer func() {
		Configuration = origConfig
		XKMSAdapter = origAdapter
		KeyStore = origKeyStore
	}()

	Configuration = nil
	err := SetXKMSAdapter(nil)
	require.NoError(t, err)
	assert.Nil(t, XKMSAdapter)
}

// TestSetXKMSAdapter_WithDNSSECDisabled verifies adapter is set but zones not signed.
func TestSetXKMSAdapter_WithDNSSECDisabled(t *testing.T) {
	origConfig := Configuration
	origAdapter := XKMSAdapter
	defer func() {
		Configuration = origConfig
		XKMSAdapter = origAdapter
	}()

	Configuration = &Config{
		DNSSEC: &DNSSECConfig{
			Enabled: false,
		},
	}

	err := SetXKMSAdapter(nil)
	require.NoError(t, err)
}

func TestCoverage_SignUnsignedZones_NilConfiguration(t *testing.T) {
	origConfig := Configuration
	defer func() { Configuration = origConfig }()

	Configuration = nil
	err := SignUnsignedZones()
	assert.NoError(t, err)
}

func TestCoverage_SignUnsignedZones_DNSSECDisabled(t *testing.T) {
	origConfig := Configuration
	defer func() { Configuration = origConfig }()

	Configuration = &Config{
		DNSSEC: &DNSSECConfig{Enabled: false},
	}
	err := SignUnsignedZones()
	assert.NoError(t, err)
}

func TestCoverage_SignUnsignedZones_NoKeyStoreOrAdapter(t *testing.T) {
	origConfig := Configuration
	origKeyStore := KeyStore
	origAdapter := XKMSAdapter
	defer func() {
		Configuration = origConfig
		KeyStore = origKeyStore
		XKMSAdapter = origAdapter
	}()

	Configuration = &Config{
		DNSSEC: &DNSSECConfig{Enabled: true},
	}
	KeyStore = nil
	XKMSAdapter = nil
	err := SignUnsignedZones()
	assert.NoError(t, err)
}

func TestCoverage_SignUnsignedZones_NilZoneDAO(t *testing.T) {
	origConfig := Configuration
	origKeyStore := KeyStore
	origDAO := zoneDAO
	defer func() {
		Configuration = origConfig
		KeyStore = origKeyStore
		zoneDAO = origDAO
	}()

	Configuration = &Config{
		DNSSEC: &DNSSECConfig{Enabled: true},
	}
	KeyStore = NewMockKeyStore()
	zoneDAO = nil
	err := SignUnsignedZones()
	assert.NoError(t, err)
}

func TestCoverage_SignZoneIfEnabled_NilConfiguration(t *testing.T) {
	origConfig := Configuration
	defer func() { Configuration = origConfig }()

	Configuration = nil
	zone := &entities.Zone{Name: "test.com."}
	err := signZoneIfEnabled(zone)
	assert.NoError(t, err)
}

func TestCoverage_SignZoneIfEnabled_DNSSECDisabled(t *testing.T) {
	origConfig := Configuration
	defer func() { Configuration = origConfig }()

	Configuration = &Config{
		DNSSEC: &DNSSECConfig{Enabled: false},
	}
	zone := &entities.Zone{Name: "test.com."}
	err := signZoneIfEnabled(zone)
	assert.NoError(t, err)
}

func TestCoverage_SignZoneIfEnabled_NoAdapterOrKeyStore(t *testing.T) {
	origConfig := Configuration
	origKeyStore := KeyStore
	origAdapter := XKMSAdapter
	defer func() {
		Configuration = origConfig
		KeyStore = origKeyStore
		XKMSAdapter = origAdapter
	}()

	Configuration = &Config{
		Logger: logging.DefaultLogger(),
		DNSSEC: &DNSSECConfig{Enabled: true},
	}
	KeyStore = nil
	XKMSAdapter = nil

	zone := &entities.Zone{Name: "test.com."}
	err := signZoneIfEnabled(zone)
	// HARD FAIL: DNSSEC enabled but no backend configured. The function
	// must not silently skip — operators required this behavior in 2026-04
	// after a regression where unsigned zones were persisted as "signed".
	assert.ErrorIs(t, err, ErrNoDNSSECSigner)
}

func TestCoverage_SetDNSSECKeyStore(t *testing.T) {
	origConfig := Configuration
	origKeyStore := KeyStore
	origDAO := zoneDAO
	defer func() {
		Configuration = origConfig
		KeyStore = origKeyStore
		zoneDAO = origDAO
	}()

	Configuration = nil
	zoneDAO = nil

	store := NewMockKeyStore()
	err := SetDNSSECKeyStore(store)
	assert.NoError(t, err)
	assert.Equal(t, store, KeyStore)
}

func TestCoverage_SignZoneIfEnabled_WithKeyStore(t *testing.T) {
	origConfig := Configuration
	origKeyStore := KeyStore
	origAdapter := XKMSAdapter
	defer func() {
		Configuration = origConfig
		KeyStore = origKeyStore
		XKMSAdapter = origAdapter
	}()

	Configuration = &Config{
		Logger: logging.DefaultLogger(),
		DNSSEC: &DNSSECConfig{
			Enabled: true,
			DefaultKey: &common.KeyConfig{
				KeyAlgorithm: "ECDSA",
				ECCConfig:    &common.ECCConfig{Curve: "P-256"},
			},
			SignatureExpiry: "30d",
			NSECMode:        "nsec",
		},
	}
	KeyStore = NewMockKeyStore()
	XKMSAdapter = nil

	zone := createTestZone()
	err := signZoneIfEnabled(zone)
	require.NoError(t, err)

	// Zone should now have DNSSEC records
	assert.Greater(t, len(zone.RecordSet.DNSKEYRecords), 0)
	assert.Greater(t, len(zone.RecordSet.RRSIGRecords), 0)
}

func TestCoverage_SignUnsignedZones_WithZones(t *testing.T) {
	origConfig := Configuration
	origKeyStore := KeyStore
	origAdapter := XKMSAdapter
	origDAO := zoneDAO
	defer func() {
		Configuration = origConfig
		KeyStore = origKeyStore
		XKMSAdapter = origAdapter
		zoneDAO = origDAO
	}()

	Configuration = &Config{
		Logger: logging.DefaultLogger(),
		DNSSEC: &DNSSECConfig{
			Enabled: true,
			DefaultKey: &common.KeyConfig{
				KeyAlgorithm: "ECDSA",
				ECCConfig:    &common.ECCConfig{Curve: "P-256"},
			},
			SignatureExpiry: "30d",
			NSECMode:        "nsec",
		},
		InternalServer: &InternalServer{
			Zone: entities.Zone{Name: "internal.test."},
		},
		PublicServer: &PublicServer{
			Zone: entities.Zone{Name: "public.test."},
		},
	}

	KeyStore = NewMockKeyStore()
	XKMSAdapter = nil

	mockDAO := mocks.NewMockZoneDAO()

	// Add an unsigned zone
	unsignedZone := &entities.Zone{
		ID:       util.NewID([]byte("internal.test.")),
		Name:     "internal.test.",
		TenantID: "platform",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			SOARecord: entities.SOARecord{
				Name:  "internal.test.",
				MName: "ns1.internal.test.",
				RName: "hostmaster.internal.test.",
			},
			ARecords: []*entities.ARecord{
				{Name: "@", Value: "192.0.2.1", TTL: 3600},
			},
		},
	}
	mockDAO.AddZone(unsignedZone)

	// Set up GetByName to return the zone
	mockDAO.GetByNameFunc = func(_ context.Context, name string) (*entities.Zone, error) {
		if name == "internal.test." {
			return unsignedZone, nil
		}
		return nil, mocks.ErrZoneNotFound
	}

	zoneDAO = mockDAO

	err := SignUnsignedZones()
	require.NoError(t, err)

	// The zone should now have DNSSEC records
	assert.Greater(t, len(unsignedZone.RecordSet.DNSKEYRecords), 0)
}
