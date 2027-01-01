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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With no public address configured (the default since the outside lookup is
// opt-in), ${PUBLIC_IPv4} and ${PUBLIC_IPv6} expand to "". processZone must
// not sign or save an A or AAAA record with no address, or the DNSSEC type
// bitmap claims a record that resolves to nothing.
func TestProcessZone_NoPublicAddressDropsUnresolvedRecords(t *testing.T) {
	origConfig := Configuration
	origKeyStore := KeyStore
	origAdapter := XKMSAdapter
	origIPv4 := macros["PUBLIC_IPv4"]
	origIPv6 := macros["PUBLIC_IPv6"]
	defer func() {
		Configuration = origConfig
		KeyStore = origKeyStore
		XKMSAdapter = origAdapter
		macros["PUBLIC_IPv4"] = origIPv4
		macros["PUBLIC_IPv6"] = origIPv6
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
	macros["PUBLIC_IPv4"] = ""
	macros["PUBLIC_IPv6"] = ""

	mockDAO := mocks.NewMockZoneDAO()
	zone := entities.Zone{
		Name:     "newzone.com.",
		TenantID: "test-tenant",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			SOARecord: entities.SOARecord{
				Name:  "newzone.com.",
				MName: "ns1.newzone.com.",
				RName: "hostmaster.newzone.com.",
			},
			ARecords: []*entities.ARecord{
				{Name: "www", Value: "${PUBLIC_IPv4}", TTL: 3600},
				{Name: "app", Value: "192.0.2.10", TTL: 3600},
			},
			AAAARecords: []*entities.AAAARecord{
				{Name: "www", Value: "${PUBLIC_IPv6}", TTL: 3600},
			},
		},
	}

	err := processZone(zone, mockDAO, "public")
	require.NoError(t, err)

	saved, err := mockDAO.GetByName(context.Background(), "newzone.com.")
	require.NoError(t, err)
	require.NotNil(t, saved)

	for _, r := range saved.RecordSet.ARecords {
		assert.NotEmpty(t, r.Value, "A record %q saved with no address", r.Name)
	}
	for _, r := range saved.RecordSet.AAAARecords {
		assert.NotEmpty(t, r.Value, "AAAA record %q saved with no address", r.Name)
	}
	require.Len(t, saved.RecordSet.ARecords, 1)
	assert.Equal(t, "app", saved.RecordSet.ARecords[0].Name)
	assert.Equal(t, "192.0.2.10", saved.RecordSet.ARecords[0].Value)
	assert.Empty(t, saved.RecordSet.AAAARecords)
	assert.Greater(t, len(saved.RecordSet.RRSIGRecords), 0)
}

func TestProcessZone_RestoresPublicAddressRecordsOnceConfigured(t *testing.T) {
	origConfig := Configuration
	origKeyStore := KeyStore
	origAdapter := XKMSAdapter
	origIPv4 := macros["PUBLIC_IPv4"]
	origIPv6 := macros["PUBLIC_IPv6"]
	defer func() {
		Configuration = origConfig
		KeyStore = origKeyStore
		XKMSAdapter = origAdapter
		macros["PUBLIC_IPv4"] = origIPv4
		macros["PUBLIC_IPv6"] = origIPv6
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

	// Expand rewrites the records in place, so every call gets fresh ones.
	template := func() entities.Zone {
		return entities.Zone{
			Name:     "newzone.com.",
			TenantID: "test-tenant",
			TTL:      3600,
			RecordSet: entities.RecordSet{
				SOARecord: entities.SOARecord{
					Name:  "newzone.com.",
					MName: "ns1.newzone.com.",
					RName: "hostmaster.newzone.com.",
				},
				ARecords: []*entities.ARecord{
					{Name: "ns1", Value: "${PUBLIC_IPv4}", TTL: 3600},
					{Name: "@", Value: "${PUBLIC_IPv4}", TTL: 3600},
					{Name: "app", Value: "192.0.2.10", TTL: 3600},
				},
				AAAARecords: []*entities.AAAARecord{
					{Name: "ns1", Value: "${PUBLIC_IPv6}", TTL: 3600},
				},
			},
		}
	}

	mockDAO := mocks.NewMockZoneDAO()

	// First boot: no public address configured.
	macros["PUBLIC_IPv4"] = ""
	macros["PUBLIC_IPv6"] = ""
	require.NoError(t, processZone(template(), mockDAO, "public"))

	saved, err := mockDAO.GetByName(context.Background(), "newzone.com.")
	require.NoError(t, err)
	require.NotNil(t, saved)
	require.Len(t, saved.RecordSet.ARecords, 1)
	assert.Equal(t, "app", saved.RecordSet.ARecords[0].Name)
	assert.Empty(t, saved.RecordSet.AAAARecords)
	firstSerial := saved.RecordSet.SOARecord.Serial

	// Restart with public addresses configured.
	macros["PUBLIC_IPv4"] = "192.0.2.20"
	macros["PUBLIC_IPv6"] = "2001:db8::20"
	require.NoError(t, processZone(template(), mockDAO, "public"))

	saved, err = mockDAO.GetByName(context.Background(), "newzone.com.")
	require.NoError(t, err)
	require.NotNil(t, saved)

	aByName := map[string]string{}
	for _, r := range saved.RecordSet.ARecords {
		aByName[r.Name] = r.Value
	}
	assert.Equal(t, "192.0.2.20", aByName["ns1"], "A ns1 not restored")
	assert.Equal(t, "192.0.2.20", aByName["@"], "A @ not restored")
	assert.Equal(t, "192.0.2.10", aByName["app"])
	require.Len(t, saved.RecordSet.AAAARecords, 1, "AAAA ns1 not restored")
	assert.Equal(t, "ns1", saved.RecordSet.AAAARecords[0].Name)
	assert.Equal(t, "2001:db8::20", saved.RecordSet.AAAARecords[0].Value)
	assert.Greater(t, len(saved.RecordSet.RRSIGRecords), 0)
	assert.Equal(t, 1, mockDAO.ZoneCount())

	assert.Equal(t, firstSerial+1, saved.RecordSet.SOARecord.Serial,
		"restoring records must advance the SOA serial")
	restoredSerial := saved.RecordSet.SOARecord.Serial

	aCount := len(saved.RecordSet.ARecords)
	aaaaCount := len(saved.RecordSet.AAAARecords)

	// A further restart with the same addresses adds no duplicates.
	require.NoError(t, processZone(template(), mockDAO, "public"))
	saved, err = mockDAO.GetByName(context.Background(), "newzone.com.")
	require.NoError(t, err)
	require.NotNil(t, saved)
	assert.Len(t, saved.RecordSet.ARecords, aCount)
	assert.Len(t, saved.RecordSet.AAAARecords, aaaaCount)
	assert.Equal(t, 1, mockDAO.ZoneCount())
	assert.Equal(t, restoredSerial, saved.RecordSet.SOARecord.Serial,
		"a restart that restores nothing must keep the SOA serial")
}

// setupPublicAddressZoneTest configures DNSSEC with a mock key store and
// restores the package state and public address macros when the test ends.
func setupPublicAddressZoneTest(t *testing.T) {
	t.Helper()
	origConfig := Configuration
	origKeyStore := KeyStore
	origAdapter := XKMSAdapter
	origIPv4 := macros["PUBLIC_IPv4"]
	origIPv6 := macros["PUBLIC_IPv6"]
	t.Cleanup(func() {
		Configuration = origConfig
		KeyStore = origKeyStore
		XKMSAdapter = origAdapter
		macros["PUBLIC_IPv4"] = origIPv4
		macros["PUBLIC_IPv6"] = origIPv6
	})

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
}

// publicAddressWWWTemplate returns a fresh zone template whose www A and
// AAAA records use the public address macros.
func publicAddressWWWTemplate() entities.Zone {
	return entities.Zone{
		Name:     "newzone.com.",
		TenantID: "test-tenant",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			SOARecord: entities.SOARecord{
				Name:  "newzone.com.",
				MName: "ns1.newzone.com.",
				RName: "hostmaster.newzone.com.",
			},
			ARecords: []*entities.ARecord{
				{Name: "www", Value: "${PUBLIC_IPv4}", TTL: 3600},
				{Name: "app", Value: "192.0.2.10", TTL: 3600},
			},
			AAAARecords: []*entities.AAAARecord{
				{Name: "www", Value: "${PUBLIC_IPv6}", TTL: 3600},
			},
		},
	}
}

func countAddressRecords(zone *entities.Zone, name string) (a, aaaa int) {
	for _, r := range zone.RecordSet.ARecords {
		if r != nil && r.Name == name {
			a++
		}
	}
	for _, r := range zone.RecordSet.AAAARecords {
		if r != nil && r.Name == name {
			aaaa++
		}
	}
	return a, aaaa
}

func TestProcessZone_DeletedPublicAddressRecordNotRestored(t *testing.T) {
	setupPublicAddressZoneTest(t)
	ctx := context.Background()
	mockDAO := mocks.NewMockZoneDAO()

	// First boot with public addresses configured saves A www.
	macros["PUBLIC_IPv4"] = "192.0.2.20"
	macros["PUBLIC_IPv6"] = "2001:db8::20"
	require.NoError(t, processZone(publicAddressWWWTemplate(), mockDAO, "public"))

	saved, err := mockDAO.GetByName(ctx, "newzone.com.")
	require.NoError(t, err)
	require.NotNil(t, saved)
	a, _ := countAddressRecords(saved, "www")
	require.Equal(t, 1, a)

	// The operator deletes A www.
	kept := make([]*entities.ARecord, 0, len(saved.RecordSet.ARecords))
	for _, r := range saved.RecordSet.ARecords {
		if r.Name != "www" {
			kept = append(kept, r)
		}
	}
	saved.RecordSet.ARecords = kept
	require.NoError(t, mockDAO.Save(ctx, saved))

	// A restart with the same addresses leaves it deleted.
	require.NoError(t, processZone(publicAddressWWWTemplate(), mockDAO, "public"))
	saved, err = mockDAO.GetByName(ctx, "newzone.com.")
	require.NoError(t, err)
	require.NotNil(t, saved)
	a, _ = countAddressRecords(saved, "www")
	assert.Equal(t, 0, a, "operator-deleted A www restored")
}

// An operator who adds and then deletes a record the first boot held back
// owns that name: a later restart with public addresses configured must not
// bring the template's record back (Codex round 5 P1 on #2573).
func TestProcessZone_OperatorMutationClearsPendingAddressRecords(t *testing.T) {
	setupPublicAddressZoneTest(t)
	ctx := context.Background()
	mockDAO := mocks.NewMockZoneDAO()

	// First boot without public addresses holds A and AAAA www back.
	macros["PUBLIC_IPv4"] = ""
	macros["PUBLIC_IPv6"] = ""
	require.NoError(t, processZone(publicAddressWWWTemplate(), mockDAO, "public"))
	saved, err := mockDAO.GetByName(ctx, "newzone.com.")
	require.NoError(t, err)
	require.NotNil(t, saved)
	require.ElementsMatch(t, []string{"A/www", "AAAA/www"}, saved.PendingAddressRecords)

	// The operator adds and deletes A and AAAA www through the service.
	svc, _ := createServiceWithMockDAO(t, "test-tenant")
	svc.zoneDAO = mockDAO
	require.NoError(t, svc.AddRecord(ctx, "www.newzone.com.", "A", "198.51.100.7", 0))
	require.NoError(t, svc.DeleteRecord(ctx, "www.newzone.com.", "A"))
	require.NoError(t, svc.AddRecord(ctx, "www.newzone.com.", "AAAA", "2001:db8::7", 0))
	require.NoError(t, svc.DeleteRecord(ctx, "www.newzone.com.", "AAAA"))

	// A restart still without public addresses keeps the pending list clear.
	require.NoError(t, processZone(publicAddressWWWTemplate(), mockDAO, "public"))
	saved, err = mockDAO.GetByName(ctx, "newzone.com.")
	require.NoError(t, err)
	require.NotNil(t, saved)
	assert.Empty(t, saved.PendingAddressRecords)

	// Once the public addresses are configured, neither record comes back.
	macros["PUBLIC_IPv4"] = "192.0.2.20"
	macros["PUBLIC_IPv6"] = "2001:db8::20"
	require.NoError(t, processZone(publicAddressWWWTemplate(), mockDAO, "public"))
	saved, err = mockDAO.GetByName(ctx, "newzone.com.")
	require.NoError(t, err)
	require.NotNil(t, saved)
	a, aaaa := countAddressRecords(saved, "www")
	assert.Equal(t, 0, a, "operator-deleted A www restored")
	assert.Equal(t, 0, aaaa, "operator-deleted AAAA www restored")
	assert.Empty(t, saved.PendingAddressRecords)
}

func TestProcessZone_CNAMEReplacementNotShadowed(t *testing.T) {
	ctx := context.Background()

	t.Run("replaced after first boot", func(t *testing.T) {
		setupPublicAddressZoneTest(t)
		mockDAO := mocks.NewMockZoneDAO()
		macros["PUBLIC_IPv4"] = "192.0.2.20"
		macros["PUBLIC_IPv6"] = "2001:db8::20"
		require.NoError(t, processZone(publicAddressWWWTemplate(), mockDAO, "public"))

		saved, err := mockDAO.GetByName(ctx, "newzone.com.")
		require.NoError(t, err)
		require.NotNil(t, saved)

		// The operator replaces www's address records with a CNAME.
		kept := make([]*entities.ARecord, 0, len(saved.RecordSet.ARecords))
		for _, r := range saved.RecordSet.ARecords {
			if r.Name != "www" {
				kept = append(kept, r)
			}
		}
		saved.RecordSet.ARecords = kept
		saved.RecordSet.AAAARecords = nil
		saved.RecordSet.CNAMERecords = append(saved.RecordSet.CNAMERecords,
			&entities.CNAMERecord{Name: "www", Value: "app.newzone.com.", TTL: 3600})
		require.NoError(t, mockDAO.Save(ctx, saved))

		require.NoError(t, processZone(publicAddressWWWTemplate(), mockDAO, "public"))
		saved, err = mockDAO.GetByName(ctx, "newzone.com.")
		require.NoError(t, err)
		require.NotNil(t, saved)
		a, aaaa := countAddressRecords(saved, "www")
		assert.Equal(t, 0, a, "A www added beside the CNAME")
		assert.Equal(t, 0, aaaa, "AAAA www added beside the CNAME")
		require.Len(t, saved.RecordSet.CNAMERecords, 1)
		assert.Equal(t, "www", saved.RecordSet.CNAMERecords[0].Name)
	})

	t.Run("added while the record was pending", func(t *testing.T) {
		setupPublicAddressZoneTest(t)
		mockDAO := mocks.NewMockZoneDAO()
		macros["PUBLIC_IPv4"] = ""
		macros["PUBLIC_IPv6"] = ""
		require.NoError(t, processZone(publicAddressWWWTemplate(), mockDAO, "public"))

		saved, err := mockDAO.GetByName(ctx, "newzone.com.")
		require.NoError(t, err)
		require.NotNil(t, saved)
		saved.RecordSet.CNAMERecords = append(saved.RecordSet.CNAMERecords,
			&entities.CNAMERecord{Name: "www", Value: "app.newzone.com.", TTL: 3600})
		require.NoError(t, mockDAO.Save(ctx, saved))

		macros["PUBLIC_IPv4"] = "192.0.2.20"
		macros["PUBLIC_IPv6"] = "2001:db8::20"
		require.NoError(t, processZone(publicAddressWWWTemplate(), mockDAO, "public"))
		saved, err = mockDAO.GetByName(ctx, "newzone.com.")
		require.NoError(t, err)
		require.NotNil(t, saved)
		a, aaaa := countAddressRecords(saved, "www")
		assert.Equal(t, 0, a, "A www added beside the CNAME")
		assert.Equal(t, 0, aaaa, "AAAA www added beside the CNAME")
		require.Len(t, saved.RecordSet.CNAMERecords, 1)
	})
}
