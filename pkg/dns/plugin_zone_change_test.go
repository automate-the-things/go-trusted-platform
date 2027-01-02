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
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/mocks"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// changedBeforeSave runs change between the read of a zone and its save. A
// saver that holds the zone lock makes change wait; done gives its result.
type changedBeforeSave struct {
	dao.ZoneDAO
	change func() error
	done   chan error
}

func (d *changedBeforeSave) Save(ctx context.Context, zone *entities.Zone) error {
	if zoneChangeMu.TryLock() {
		zoneChangeMu.Unlock()
		d.done <- d.change()
	} else {
		go func() { d.done <- d.change() }()
	}
	return d.ZoneDAO.Save(ctx, zone)
}

// pluginZoneSave is one way the plugin saves a zone that is stored already.
type pluginZoneSave struct {
	// prepare brings the stored zone into the state that makes save save it.
	prepare func(*testing.T, *entities.Zone)
	save    func(dao.ZoneDAO) error
}

func pluginZoneSaves() map[string]pluginZoneSave {
	return map[string]pluginZoneSave{
		"restored address": {
			prepare: func(_ *testing.T, zone *entities.Zone) {
				macros["PUBLIC_IPv4"] = "192.0.2.20"
				zone.PendingAddressRecords = []string{"A/www"}
			},
			save: func(zones dao.ZoneDAO) error { return processZone(pendingTemplate(), zones, "public") },
		},
		"pending list": {
			prepare: func(_ *testing.T, zone *entities.Zone) {
				macros["PUBLIC_IPv4"] = "192.0.2.20"
				zone.PendingAddressRecords = []string{"A/www"}
				zone.AddCNAMERecord(&entities.CNAMERecord{Name: "www", Value: "web.example.com.", TTL: 300})
			},
			save: func(zones dao.ZoneDAO) error { return processZone(pendingTemplate(), zones, "public") },
		},
		"deferred signing": {
			prepare: func(t *testing.T, _ *entities.Zone) { enablePluginSigning(t) },
			save: func(zones dao.ZoneDAO) error {
				zoneDAO = zones
				return SignUnsignedZones()
			},
		},
	}
}

func pendingTemplate() entities.Zone {
	zone := serialTestZone(serialZone, 7)
	zone.AddARecord(&entities.ARecord{Name: "www", Value: "${PUBLIC_IPv4}", TTL: 3600})
	return *zone
}

// enablePluginSigning gives the plugin a key store and serialZone as its zone,
// after the zone was stored without signatures.
func enablePluginSigning(t *testing.T) {
	t.Helper()
	origKeyStore, origAdapter := KeyStore, XKMSAdapter
	t.Cleanup(func() { KeyStore, XKMSAdapter = origKeyStore, origAdapter })
	KeyStore, XKMSAdapter = NewMockKeyStore(), nil
	Configuration = &Config{
		Logger: logging.DefaultLogger(),
		DNSSEC: &DNSSECConfig{
			Enabled:         true,
			DefaultKey:      &common.KeyConfig{KeyAlgorithm: "ECDSA", ECCConfig: &common.ECCConfig{Curve: "P-256"}},
			SignatureExpiry: "30d",
			NSECMode:        "nsec",
		},
		InternalServer: &InternalServer{Zone: entities.Zone{Name: serialZone}},
	}
}

// TestPluginZoneSave_KeepsAParallelChange: a record added while the plugin
// saves a zone is stored beside what the plugin changed.
func TestPluginZoneSave_KeepsAParallelChange(t *testing.T) {
	ctx := context.Background()
	for name, tc := range pluginZoneSaves() {
		t.Run(name, func(t *testing.T) {
			setupSerialPlugin(t)
			svc := newSerialService(t, 7, serialZone)
			require.NoError(t, svc.ChangeZone(ctx, serialZone, func(zone *entities.Zone) error {
				tc.prepare(t, zone)
				return nil
			}))
			zones := &changedBeforeSave{ZoneDAO: svc.zoneDAO, done: make(chan error, 1), change: func() error {
				return svc.AddRecord(ctx, "second.example.internal.", "A", "192.0.2.3", 300)
			}}

			require.NoError(t, tc.save(zones))
			require.NoError(t, <-zones.done)

			zone, err := svc.Zone(ctx, serialZone)
			require.NoError(t, err)
			_, err = FindRecord(zone, "A", "second")
			assert.NoError(t, err, "the record change is lost")
		})
	}
}

// TestPluginZoneSave_ReadsTheStoredZone: the plugin changes the zone as it is
// stored, not the copy a lagging replica answers with, and it does not sign a
// deleted zone into the store again.
func TestPluginZoneSave_ReadsTheStoredZone(t *testing.T) {
	ctx := context.Background()
	for name, tc := range pluginZoneSaves() {
		t.Run(name, func(t *testing.T) {
			setupSerialPlugin(t)
			svc, storage := newLaggingService(t)
			require.NoError(t, svc.ChangeZone(ctx, serialZone, func(zone *entities.Zone) error {
				tc.prepare(t, zone)
				return nil
			}))
			storage.hold(t, serialZone)
			require.NoError(t, quicbaas.NewZoneDAO(storage.MockStorage, logging.DefaultLogger()).
				Save(ctx, earlierChange(storage.current(t, serialZone))))

			require.NoError(t, tc.save(svc.zoneDAO))

			_, err := FindRecord(storage.current(t, serialZone), "A", "first")
			assert.NoError(t, err, "the earlier change is lost")
		})
	}

	t.Run("deleted", func(t *testing.T) {
		setupSerialPlugin(t)
		svc, storage := newLaggingService(t)
		storage.hold(t, serialZone)
		require.NoError(t, svc.DeleteZone(ctx, serialZone))
		enablePluginSigning(t)
		zoneDAO = svc.zoneDAO
		require.NoError(t, SignUnsignedZones())
		assert.Nil(t, storage.current(t, serialZone), "the zone is stored again")
	})
}

// TestPluginZoneCreate_KeepsAParallelCreate: of the plugin and a create call
// that store the same new zone, the later one leaves the stored zone alone.
func TestPluginZoneCreate_KeepsAParallelCreate(t *testing.T) {
	ctx := context.Background()
	creates := map[string]struct {
		zone   string
		create func(dao.ZoneDAO) error
	}{
		"configured zone": {serialZone, func(zones dao.ZoneDAO) error {
			return processZone(*serialTestZone(serialZone, 7), zones, "internal")
		}},
		"saved through the plugin": {serialZone, func(zones dao.ZoneDAO) error {
			zoneDAO = zones
			return Save(ctx, serialTestZone(serialZone, 7))
		}},
		"network zone": {"lab.example.internal.", func(zones dao.ZoneDAO) error {
			return InitNetworkZoneSubdomains(ctx, serialConfig(), []string{"lab"}, zones, "platform")
		}},
	}
	for name, tc := range creates {
		t.Run(name, func(t *testing.T) {
			setupSerialPlugin(t)
			svc := newSerialService(t, 7)
			zones := &changedBeforeSave{ZoneDAO: svc.zoneDAO, done: make(chan error, 1), change: func() error {
				return svc.CreateZoneFrom(ctx, earlierChange(serialTestZone(tc.zone, 7)))
			}}

			require.NoError(t, tc.create(zones))
			createErr := <-zones.done

			zone, err := svc.Zone(ctx, tc.zone)
			require.NoError(t, err)
			if _, err := FindRecord(zone, "A", "first"); err != nil {
				assert.ErrorIs(t, createErr, ErrZoneAlreadyExists, "the create succeeded and its zone is lost")
			} else {
				assert.NoError(t, createErr, "a refused create changed the stored zone")
			}
			assert.ErrorIs(t, createErr, ErrZoneAlreadyExists)
		})
	}
}

// TestInitNetworkZoneSubdomains_KeepsAZoneItCannotRead: a sub-zone is created
// only when the store answers that it holds none.
func TestInitNetworkZoneSubdomains_KeepsAZoneItCannotRead(t *testing.T) {
	zones := mocks.NewMockZoneDAO()
	zones.GetFunc = func(context.Context, uint64) (*entities.Zone, error) { return nil, mocks.ErrMockGet }
	saved := false
	zones.SaveFunc = func(context.Context, *entities.Zone) error { saved = true; return nil }

	err := InitNetworkZoneSubdomains(context.Background(), serialConfig(), []string{"lab"}, zones, "platform")
	assert.ErrorIs(t, err, mocks.ErrMockGet)
	assert.False(t, saved, "a zone is stored")
}
