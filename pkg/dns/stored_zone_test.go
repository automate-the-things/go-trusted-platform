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
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/mocks"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// laggingStorage answers an ordinary read of an entity it was told to hold
// with the bytes the entity had then, as a replica that lags behind does. The
// strict lookup still reads the current entity.
type laggingStorage struct {
	*quicbaas.MockStorage
	held map[uint64][]byte
}

func (s *laggingStorage) Get(
	ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {

	if data, ok := s.held[id]; ok {
		return data, true, nil
	}
	return s.MockStorage.Get(ctx, entityType, id, shardID)
}

// Query lags as Get does.
func (s *laggingStorage) Query(
	ctx context.Context, entityType, indexField string, value []byte, shardID uint64) ([]*service.Entity, error) {

	current, err := s.MockStorage.Query(ctx, entityType, indexField, value, shardID)
	if err != nil {
		return nil, err
	}
	rows := make([]*service.Entity, 0, len(current)+len(s.held))
	for id, data := range s.held {
		rows = append(rows, &service.Entity{ID: id, Data: data})
	}
	for _, row := range current {
		if _, ok := s.held[row.ID]; !ok {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

// hold makes ordinary reads of the named zone answer its current state from
// now on, whatever is saved or deleted later.
func (s *laggingStorage) hold(t *testing.T, name string) {
	t.Helper()
	id := util.NewID([]byte(name))
	data, found, err := s.MockStorage.Get(context.Background(), "Zone", id, 0)
	require.NoError(t, err)
	require.True(t, found)
	s.held[id] = data
}

// current reads the named zone past the lag. nil means it is not stored.
func (s *laggingStorage) current(t *testing.T, name string) *entities.Zone {
	t.Helper()
	zone, err := quicbaas.NewZoneDAO(s.MockStorage, logging.DefaultLogger()).
		Get(context.Background(), util.NewID([]byte(name)))
	if isConfirmedMiss(err) {
		return nil
	}
	require.NoError(t, err)
	return zone
}

// newLaggingService returns a service on a laggingStorage that holds
// serialZone, which is also its internal server's zone.
func newLaggingService(t *testing.T) (*Service, *laggingStorage) {
	t.Helper()
	storage := &laggingStorage{MockStorage: quicbaas.NewMockStorage(), held: map[uint64][]byte{}}
	require.NoError(t, storage.Start(context.Background()))
	svc, err := NewService(&Params{
		TenantID: "platform", Config: serialConfig(), Datastore: NewDatastore(storage, logging.DefaultLogger())})
	require.NoError(t, err)
	require.NoError(t, svc.CreateZoneFrom(context.Background(), serialTestZone(serialZone, 7)))
	return svc, storage
}

// zoneChanges are the calls of the service that change a stored serialZone.
var zoneChanges = map[string]func(context.Context, *Service) error{
	"ChangeZone": func(ctx context.Context, svc *Service) error {
		return svc.ChangeZone(ctx, serialZone, func(zone *entities.Zone) error {
			zone.RecordSet.ARecords[0].TTL = 60
			return nil
		})
	},
	"AddRecord": func(ctx context.Context, svc *Service) error {
		return svc.AddRecord(ctx, "second.example.internal.", "A", "192.0.2.3", 300)
	},
	"DeleteRecord": func(ctx context.Context, svc *Service) error {
		return svc.DeleteRecord(ctx, "ns1.example.internal.", "A")
	},
	"AddTLSARecord": func(ctx context.Context, svc *Service) error {
		return svc.AddTLSARecord(ctx, serialZone, &entities.TLSARecord{
			Name: "_443._tcp.www.example.internal.", Usage: 3, Selector: 1, MatchingType: 1, Data: "abcd", TTL: 300})
	},
	"Register": func(ctx context.Context, svc *Service) error {
		_, err := svc.Register(ctx, "second.example.internal", rfc1918TestAddr)
		return err
	},
	"RegisterWebservice": func(ctx context.Context, svc *Service) error {
		return svc.RegisterWebservice(ctx, "second.example.internal")
	},
}

// TestZoneChange_KeepsAnEarlierChangeALaggingReadMisses: a change is made to
// the zone as it is stored, not to the copy a lagging replica answers with.
func TestZoneChange_KeepsAnEarlierChangeALaggingReadMisses(t *testing.T) {
	ctx := context.Background()
	for name, change := range zoneChanges {
		t.Run(name, func(t *testing.T) {
			svc, storage := newLaggingService(t)
			storage.hold(t, serialZone)
			require.NoError(t, quicbaas.NewZoneDAO(storage.MockStorage, logging.DefaultLogger()).
				Save(ctx, earlierChange(storage.current(t, serialZone))))

			require.NoError(t, change(ctx, svc))

			zone := storage.current(t, serialZone)
			require.NotNil(t, zone)
			_, err := FindRecord(zone, "A", "first")
			assert.NoError(t, err, "the earlier change is lost")
			assert.Equal(t, uint32(21), zone.RecordSet.SOARecord.Serial, "the serial does not follow the stored one")
		})
	}
}

// TestSave_DoesNotBringBackADeletedZone: a zone read before a delete cannot be
// saved after it, also when a lagging replica still answers with the zone.
func TestSave_DoesNotBringBackADeletedZone(t *testing.T) {
	ctx := context.Background()
	saves := map[string]func(*Service, *entities.Zone) error{
		"Save":        func(svc *Service, zone *entities.Zone) error { return svc.Save(ctx, zone) },
		"SaveAndSign": func(svc *Service, zone *entities.Zone) error { return svc.SaveAndSign(ctx, zone) },
	}
	for name, save := range saves {
		for _, lagging := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/lagging=%t", name, lagging), func(t *testing.T) {
				svc, storage := newLaggingService(t)
				zone, err := svc.Zone(ctx, serialZone)
				require.NoError(t, err)
				require.NoError(t, save(svc, zone), "a stored zone is saved")
				if lagging {
					storage.hold(t, serialZone)
				}
				require.NoError(t, svc.DeleteZone(ctx, serialZone))

				assert.ErrorIs(t, save(svc, zone), ErrZoneNotFound)
				assert.Nil(t, storage.current(t, serialZone), "the zone is stored again")
			})
		}
	}
}

// TestSave_OtherTenantLearnsNothingOfTheStore: the tenant of a zone is checked
// before the zone is looked up.
func TestSave_OtherTenantLearnsNothingOfTheStore(t *testing.T) {
	svc, _ := newLaggingService(t)
	zone := serialTestZone("absent.example.", 7)
	zone.TenantID = "other"
	assert.ErrorIs(t, svc.Save(context.Background(), zone), ErrUnauthorizedZoneAccess)
}

// earlierChange is zone with a record and a serial a lagging read misses.
func earlierChange(zone *entities.Zone) *entities.Zone {
	zone.AddARecord(&entities.ARecord{Name: "first", Value: "192.0.2.2", TTL: 300})
	zone.RecordSet.SOARecord.Serial = 20
	return zone
}

// TestZoneChange_DoesNotBringBackADeletedZone: a zone that is deleted stays
// deleted when a lagging replica still answers with it.
func TestZoneChange_DoesNotBringBackADeletedZone(t *testing.T) {
	ctx := context.Background()
	for name, change := range zoneChanges {
		t.Run(name, func(t *testing.T) {
			svc, storage := newLaggingService(t)
			storage.hold(t, serialZone)
			require.NoError(t, svc.DeleteZone(ctx, serialZone))

			assert.Error(t, change(ctx, svc))
			assert.Nil(t, storage.current(t, serialZone), "the zone is stored again")
		})
	}
}

// TestRegister_UnreadableZoneIsNotCreated: a registration does not take a zone
// it cannot read for one that is not stored.
func TestRegister_UnreadableZoneIsNotCreated(t *testing.T) {
	svc, zones := createServiceWithMockDAO(t, "platform")
	svc.params.Config.AllowRegistration = true
	svc.params.Config.AllowInternalRegistration = true
	zones.GetFunc = func(context.Context, uint64) (*entities.Zone, error) { return nil, mocks.ErrMockGet }
	saved := false
	zones.SaveFunc = func(context.Context, *entities.Zone) error { saved = true; return nil }

	_, err := svc.Register(context.Background(), "www.example.lan", rfc1918TestAddr)
	assert.ErrorIs(t, err, mocks.ErrMockGet)
	assert.False(t, saved, "a zone is stored")
}

// TestRegisterWithNetworkZone_ReadsTheStoredSubZone: the registration in a
// network zone's sub-zone keeps a change a lagging read misses, and leaves a
// deleted sub-zone deleted.
func TestRegisterWithNetworkZone_ReadsTheStoredSubZone(t *testing.T) {
	ctx := context.Background()
	const subZone = "trusted.example.internal."
	setup := func(t *testing.T) (*Service, *laggingStorage) {
		svc, storage := newLaggingService(t)
		require.NoError(t, svc.CreateZoneFrom(ctx, serialTestZone(subZone, 7)))
		storage.hold(t, subZone)
		return svc, storage
	}

	t.Run("changed", func(t *testing.T) {
		svc, storage := setup(t)
		require.NoError(t, quicbaas.NewZoneDAO(storage.MockStorage, logging.DefaultLogger()).
			Save(ctx, earlierChange(storage.current(t, subZone))))
		require.NoError(t, svc.RegisterWithNetworkZone(ctx, "second", "trusted", "192.0.2.3"))

		zone := storage.current(t, subZone)
		_, err := FindRecord(zone, "A", "first")
		assert.NoError(t, err, "the earlier change is lost")
		_, err = FindRecord(zone, "A", "second")
		assert.NoError(t, err)
	})
	t.Run("deleted", func(t *testing.T) {
		svc, storage := setup(t)
		require.NoError(t, svc.DeleteZone(ctx, subZone))
		require.NoError(t, svc.RegisterWithNetworkZone(ctx, "second", "trusted", "192.0.2.3"))
		assert.Nil(t, storage.current(t, subZone), "the sub-zone is stored again")
	})
}
