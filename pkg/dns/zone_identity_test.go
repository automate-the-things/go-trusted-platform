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

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestProcessZone_IDOfAnotherZoneIsAConflict: a configured zone that was
// renamed but kept its ID does not replace the zone stored under that ID.
func TestProcessZone_IDOfAnotherZoneIsAConflict(t *testing.T) {
	ctx := context.Background()
	setupSerialPlugin(t)
	svc := newSerialService(t, 7)
	before := serialTestZone("before.example.", 7)
	before.ID = 42
	require.NoError(t, processZone(*before, svc.zoneDAO, "internal"))

	renamed := serialTestZone("after.example.", 7)
	renamed.ID = 42
	assert.ErrorIs(t, processZone(*renamed, svc.zoneDAO, "internal"), errZoneIDTaken)

	stored, err := svc.zoneDAO.Get(ctx, 42)
	require.NoError(t, err)
	assert.Equal(t, "before.example.", stored.Name)
	assert.Len(t, stored.RecordSet.ARecords, len(before.RecordSet.ARecords))
}

// TestDelete_ChecksTheStoredOwner: a zone object read before the zone changed
// hands does not delete the zone its new tenant holds.
func TestDelete_ChecksTheStoredOwner(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)
	read, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)

	other, err := svc.zoneDAO.Get(ctx, read.ID)
	require.NoError(t, err)
	other.TenantID = "other"
	require.NoError(t, svc.zoneDAO.Save(ctx, other))

	assert.ErrorIs(t, svc.Delete(ctx, read), ErrUnauthorizedZoneAccess)
	stored, err := svc.zoneDAO.Get(ctx, read.ID)
	require.NoError(t, err, "the zone of the other tenant is deleted")
	assert.Equal(t, "other", stored.TenantID)
}

// TestDelete_MissingZone: a delete by name of a zone that is not stored any
// more is ErrZoneNotFound, and one by object has nothing to do.
func TestDelete_MissingZone(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)
	read, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	require.NoError(t, svc.DeleteZone(ctx, serialZone))

	assert.NoError(t, svc.Delete(ctx, read))
	assert.ErrorIs(t, svc.DeleteZone(ctx, serialZone), ErrZoneNotFound)
}

// serviceOfTenant is a second service on the store of svc, for another tenant.
func serviceOfTenant(t *testing.T, svc *Service, tenant string) *Service {
	t.Helper()
	other, err := NewService(&Params{TenantID: tenant, Config: serialConfig(), Datastore: svc.params.Datastore})
	require.NoError(t, err)
	return other
}

// zonesNamed returns every stored zone of the name, in any letter case and
// whoever holds it.
func zonesNamed(t *testing.T, svc *Service, name string) []*entities.Zone {
	t.Helper()
	var found []*entities.Zone
	require.NoError(t, svc.zoneDAO.ForEachPage(context.Background(), datastore.PageQuery{Page: 1, PageSize: 10},
		func(page datastore.PageResult[*entities.Zone]) error {
			for _, zone := range page.Entities {
				if zoneNameKey(zone.Name) == zoneNameKey(name) {
					found = append(found, zone)
				}
			}
			return nil
		}))
	return found
}

// TestStaleZone_LeavesTheZoneCreatedAgain: a zone object read before the zone
// was deleted and its name created again changes nothing of the new zone,
// whoever created it.
func TestStaleZone_LeavesTheZoneCreatedAgain(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*Service, *entities.Zone) error{
		"Save":        func(svc *Service, zone *entities.Zone) error { return svc.Save(ctx, zone) },
		"SaveAndSign": func(svc *Service, zone *entities.Zone) error { return svc.SaveAndSign(ctx, zone) },
		"Delete":      func(svc *Service, zone *entities.Zone) error { return svc.Delete(ctx, zone) },
		"plugin Save": func(svc *Service, zone *entities.Zone) error {
			zoneDAO = svc.zoneDAO
			return Save(ctx, zone)
		},
	}
	for name, call := range calls {
		for _, tenant := range []string{"platform", "other"} {
			t.Run(name+" after "+tenant, func(t *testing.T) {
				setupSerialPlugin(t)
				svc := newSerialService(t, 7, serialZone)
				stale, err := svc.Zone(ctx, serialZone)
				require.NoError(t, err)
				require.NoError(t, svc.DeleteZone(ctx, serialZone))

				again := serialTestZone(serialZone, 7)
				again.TenantID = tenant
				again.RecordSet.ARecords[0].Value = "198.18.0.2"
				require.NoError(t, serviceOfTenant(t, svc, tenant).CreateZoneFrom(ctx, again))

				assert.ErrorIs(t, call(svc, stale), ErrZoneNotFound)
				stored := zonesNamed(t, svc, serialZone)
				require.Len(t, stored, 1)
				assert.Equal(t, tenant, stored[0].TenantID)
				assert.Equal(t, "198.18.0.2", stored[0].RecordSet.ARecords[0].Value)
			})
		}
	}
}

// TestSave_ChecksTheStoredOwner: a zone object read before the zone changed
// hands does not replace the zone its new tenant holds.
func TestSave_ChecksTheStoredOwner(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, 7, serialZone)
	read, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	moved, err := svc.zoneDAO.Get(ctx, read.ID)
	require.NoError(t, err)
	moved.TenantID = "other"
	require.NoError(t, svc.zoneDAO.Save(ctx, moved))

	assert.ErrorIs(t, svc.Save(ctx, read), ErrUnauthorizedZoneAccess)
	assert.Equal(t, "other", zonesNamed(t, svc, serialZone)[0].TenantID)
}

// TestPluginSave_MissingZoneIsNotCreated: the plugin's Save does not store a
// zone that was deleted or never stored.
func TestPluginSave_MissingZoneIsNotCreated(t *testing.T) {
	ctx := context.Background()
	setupSerialPlugin(t)
	svc := newSerialService(t, 7, serialZone)
	zoneDAO = svc.zoneDAO
	read, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	require.NoError(t, svc.DeleteZone(ctx, serialZone))

	assert.ErrorIs(t, Save(ctx, read), ErrZoneNotFound)
	assert.ErrorIs(t, Save(ctx, serialTestZone("new.example.", 7)), ErrZoneNotFound)
	assert.Empty(t, zonesNamed(t, svc, serialZone))
	assert.Empty(t, zonesNamed(t, svc, "new.example."))
}

// storeUnderID stores the test zone of the name under an ID that does not come
// from the name, behind more zones than one that a read by name meets first.
func storeUnderID(t *testing.T, svc *Service, name, tenant string, id uint64) {
	t.Helper()
	for i, first := range []string{"a.example.", "b.example."} {
		zone := serialTestZone(first, 7)
		zone.ID = uint64(i + 1)
		require.NoError(t, svc.zoneDAO.Save(context.Background(), zone))
	}
	zone := serialTestZone(name, 7)
	zone.ID, zone.TenantID = id, tenant
	require.NoError(t, svc.zoneDAO.Save(context.Background(), zone))
}

// TestSignUnsignedZones_ExplicitID: deferred signing finds the configured zone
// under the ID its configuration gives it, and under the one it was stored by
// when the configuration changed the ID since.
func TestSignUnsignedZones_ExplicitID(t *testing.T) {
	for name, configured := range map[string]uint64{"the stored ID": 42, "another ID": 43, "no ID": 0} {
		t.Run(name, func(t *testing.T) {
			setupSerialPlugin(t)
			svc := newSerialService(t, 7)
			storeUnderID(t, svc, serialZone, "platform", 42)
			enablePluginSigning(t)
			Configuration.InternalServer.Zone.ID = configured
			zoneDAO = svc.zoneDAO

			require.NoError(t, SignUnsignedZones())
			stored := zonesNamed(t, svc, serialZone)
			require.Len(t, stored, 1)
			assert.Equal(t, uint64(42), stored[0].ID)
			assert.NotEmpty(t, stored[0].RecordSet.RRSIGRecords, "the zone is not signed")
		})
	}
}

// TestProcessZone_ChangedIDKeepsOneZone: a start with a changed configured ID
// does not store the zone a second time.
func TestProcessZone_ChangedIDKeepsOneZone(t *testing.T) {
	setupSerialPlugin(t)
	svc := newSerialService(t, 7)
	storeUnderID(t, svc, serialZone, "platform", 42)

	configured := serialTestZone(serialZone, 7)
	configured.ID = 43
	require.NoError(t, processZone(*configured, svc.zoneDAO, "internal"))

	stored := zonesNamed(t, svc, serialZone)
	require.Len(t, stored, 1)
	assert.Equal(t, uint64(42), stored[0].ID)
}

// TestZoneCreate_TakenNameInAnyForm: the calls that create a zone of their own
// find a name that is stored in another letter case, under an explicit ID or
// by another tenant, and store no second zone of it.
func TestZoneCreate_TakenNameInAnyForm(t *testing.T) {
	ctx := context.Background()
	const name = "lab.example.internal."
	creates := map[string]func(*testing.T, *Service){
		"Register": func(t *testing.T, svc *Service) {
			svc.params.Config.InternalServer = nil
			svc.params.Config.AllowInternalRegistration = true
			_, err := svc.Register(ctx, "device."+name, rfc1918TestAddr)
			assert.ErrorIs(t, err, ErrZoneAlreadyExists)
		},
		"InitNetworkZoneSubdomains": func(t *testing.T, svc *Service) {
			assert.NoError(t, InitNetworkZoneSubdomains(ctx, serialConfig(), []string{"lab"}, svc.zoneDAO, "platform"))
		},
	}
	taken := map[string]func(*testing.T, *Service){
		"letter case": func(t *testing.T, svc *Service) {
			require.NoError(t, svc.CreateZoneFrom(ctx, serialTestZone("Lab.Example.Internal.", 7)))
		},
		"explicit ID":    func(t *testing.T, svc *Service) { storeUnderID(t, svc, name, "platform", 42) },
		"another tenant": func(t *testing.T, svc *Service) { storeUnderID(t, svc, name, "other", 42) },
	}
	for call, create := range creates {
		for form, store := range taken {
			t.Run(call+" "+form, func(t *testing.T) {
				setupSerialPlugin(t)
				svc := newSerialService(t, 7)
				store(t, svc)
				before := zonesNamed(t, svc, name)
				create(t, svc)
				assert.Equal(t, before, zonesNamed(t, svc, name))
			})
		}
	}
}
