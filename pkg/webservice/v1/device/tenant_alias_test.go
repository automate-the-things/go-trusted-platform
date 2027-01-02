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

package device

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// newAliasNodes returns the services of tenant-a and tenant-b over one store.
func newAliasNodes(t *testing.T) (*quicbaas.MockStorage, nodeServices, nodeServices) {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	return storage, newNodeServices(t, storage, "tenant-a", func() {}), newNodeServices(t, storage, "tenant-b", func() {})
}

// TestTenantTemplates_ADamagedAliasedRecordIsNoMiss damages the record a
// tenant reads under another tenant's ID. Every call on that ID reports the
// failed read, and a save stores no second template beside it.
func TestTenantTemplates_ADamagedAliasedRecordIsNoMiss(t *testing.T) {
	ctx := context.Background()
	storage, a, b := newAliasNodes(t)
	require.NoError(t, a.templates.Save(ctx, &entities.DeviceTemplate{ID: 7, Name: "of a"}))
	require.NoError(t, b.templates.Save(ctx, &entities.DeviceTemplate{ID: 7, Name: "of b"}))

	rows, _, err := storage.List(ctx, entityDeviceTemplate, 10, "", 0)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	for _, row := range rows {
		if row.ID != 7 {
			storage.SetData(entityDeviceTemplate, row.ID, []byte(`{"tenant_id":"tenant-b","alias_id":7,"name":{}}`))
		}
	}

	template := &entities.DeviceTemplate{ID: 7, Name: "again"}
	_, getErr := b.templates.Get(ctx, 7)
	_, profileErr := b.templates.ToProfile(ctx, 7, nil)
	for call, err := range map[string]error{
		"get": getErr, "profile": profileErr, "save": b.templates.Save(ctx, template),
		"update": b.templates.Update(ctx, template), "delete": b.templates.Delete(ctx, template),
	} {
		var read ErrTenantRecordRead
		require.ErrorAs(t, err, &read, call)
		assert.False(t, recordMissing(err), call)
	}
	rows, _, err = storage.List(ctx, entityDeviceTemplate, 10, "", 0)
	require.NoError(t, err)
	assert.Len(t, rows, 2, "no second template is stored")

	stored, err := a.templates.Get(ctx, 7)
	require.NoError(t, err, "the other tenant's template is not concerned")
	assert.Equal(t, "of a", stored.Name)
	require.NoError(t, b.templates.Save(ctx, &entities.DeviceTemplate{ID: 8, Name: "another"}), "nor is another ID")
}

// TestTenantTemplates_APickInUseLeavesNoGapInTheIDs verifies that the IDs the
// platform hands out before and after a save follow each other, whether or not
// the picked template ID is another tenant's.
func TestTenantTemplates_APickInUseLeavesNoGapInTheIDs(t *testing.T) {
	ctx := context.Background()
	_, a, b := newAliasNodes(t)
	require.NoError(t, a.templates.Save(ctx, &entities.DeviceTemplate{ID: 7, Name: "of a"}))

	const counter = uint64(1)<<32 - 1
	for name, id := range map[string]uint64{"a free ID": 8, "another tenant's ID": 7} {
		before := device.NewID() & counter
		require.NoError(t, b.templates.Save(ctx, &entities.DeviceTemplate{ID: id, Name: name}))
		assert.Equal(t, before+1, device.NewID()&counter, name)
	}
}

// laggingStorage answers an ordinary read with the records it was given, as a
// node below linearizable consistency does. The strict lookup of the embedded
// store still reads what is stored.
type laggingStorage struct {
	*quicbaas.MockStorage
	old map[uint64][]byte
}

func (s laggingStorage) Get(ctx context.Context, entityType string, id, shardID uint64) ([]byte, bool, error) {
	if data, found := s.old[id]; found && entityType == entityDeviceTemplate {
		return data, true, nil
	}
	return s.MockStorage.Get(ctx, entityType, id, shardID)
}

// TestTenantTemplates_AProfileIsBuiltFromTheAuthorizedRecord reuses the ID of
// another tenant's deleted template on a node whose ordinary reads still
// answer the deleted one. The profile holds the configuration of the template
// the caller owns.
func TestTenantTemplates_AProfileIsBuiltFromTheAuthorizedRecord(t *testing.T) {
	ctx := context.Background()
	storage, _, b := newAliasNodes(t)
	earlier := &entities.DeviceTemplate{ID: 7, Name: "of b", Role: entities.DeviceRoleEdge, Config: []byte("domain: b.example")}
	require.NoError(t, b.templates.Save(ctx, earlier))
	a := newNodeServices(t, laggingStorage{MockStorage: storage, old: storage.GetAllData(entityDeviceTemplate)}, "tenant-a", func() {})
	require.NoError(t, b.templates.Delete(ctx, earlier))
	require.NoError(t, a.templates.Save(ctx, &entities.DeviceTemplate{
		ID: 7, Name: "of a", Role: entities.DeviceRoleGateway, Config: []byte("domain: a.example"),
	}))

	plain, err := a.templates.ToProfile(ctx, 7, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"domain": "a.example"}, plain.Config)
	assert.Equal(t, entities.DeviceRoleGateway, plain.Role)
	assert.Equal(t, "tenant-a", plain.TenantID)

	merged, err := a.templates.ToProfileWithConfigOverrides(ctx, 7, nil, map[string]interface{}{"hostname": "node-1"})
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"domain": "a.example", "hostname": "node-1"}, merged.Config)
	assert.Equal(t, entities.DeviceRoleGateway, merged.Role)
	assert.Equal(t, "tenant-a", merged.TenantID)
}
