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
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// heldProfiles and heldTemplates run beforeSave ahead of every save.
type heldProfiles struct {
	*device.ProfileService
	beforeSave func()
}

func (p heldProfiles) Save(ctx context.Context, profile *entities.DeviceProfile) error {
	p.beforeSave()
	return p.ProfileService.Save(ctx, profile)
}

type heldTemplates struct {
	*device.TemplateService
	beforeSave func()
}

func (p heldTemplates) Save(ctx context.Context, template *entities.DeviceTemplate) error {
	p.beforeSave()
	return p.TemplateService.Save(ctx, template)
}

// nodeServices are the services one control-plane node holds to tenantID.
// Each node builds its own DAOs over the shared storage.
type nodeServices struct {
	tenantID  string
	profiles  device.DeviceProfileService
	templates device.DeviceTemplateService
}

func newNodeServices(t *testing.T, storage *quicbaas.MockStorage, tenantID string, beforeSave func()) nodeServices {
	t.Helper()
	ds := device.NewDatastore(storage, logging.DefaultLogger())
	profiles, err := device.NewProfileService(ds)
	require.NoError(t, err)
	templates, err := device.NewTemplateService(ds)
	require.NoError(t, err)
	caller := func(context.Context) (string, error) { return tenantID, nil }
	return nodeServices{
		tenantID:  tenantID,
		profiles:  NewTenantProfileService(heldProfiles{profiles, beforeSave}, "", caller),
		templates: NewTenantTemplateService(heldTemplates{templates, beforeSave}, "", caller),
	}
}

// onBothNodes runs save on a node of each tenant, and lets neither write
// before both have passed their check once.
func onBothNodes(t *testing.T, save func(node nodeServices) error) ([2]nodeServices, [2]error) {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	var bothChecked, done sync.WaitGroup
	bothChecked.Add(2)
	var nodes [2]nodeServices
	for i, tenantID := range []string{"tenant-a", "tenant-b"} {
		var once sync.Once
		nodes[i] = newNodeServices(t, storage, tenantID, func() {
			once.Do(func() {
				bothChecked.Done()
				bothChecked.Wait()
			})
		})
	}
	var results [2]error
	for i, node := range nodes {
		done.Add(1)
		go func() {
			defer done.Done()
			results[i] = save(node)
		}()
	}
	done.Wait()
	return nodes, results
}

// Two nodes that both found a profile ID free give it to one tenant. The other
// one is told that the ID is taken, and its tenant reads nothing under it.
func TestTenantProfiles_TwoNodesGiveAnIDToOneTenant(t *testing.T) {
	ctx := context.Background()
	nodes, results := onBothNodes(t, func(node nodeServices) error {
		return node.profiles.Save(ctx, &entities.DeviceProfile{ID: 7, Name: node.tenantID})
	})
	winner := 0
	if results[0] != nil {
		winner = 1
	}
	require.NoError(t, results[winner])
	var taken device.ErrProfileIDTaken
	require.ErrorAs(t, results[1-winner], &taken)

	stored, err := nodes[winner].profiles.Get(ctx, 7)
	require.NoError(t, err)
	assert.Equal(t, nodes[winner].tenantID, stored.Name)
	_, err = nodes[1-winner].profiles.Get(ctx, 7)
	require.Error(t, err)

	require.NoError(t, nodes[winner].profiles.Save(ctx, &entities.DeviceProfile{ID: 7, Name: "again"}), "a reseed")
}

// Two tenants that pick one template ID on two nodes at once each keep their
// own template under it.
func TestTenantTemplates_TwoNodesKeepBothTenantsTemplates(t *testing.T) {
	ctx := context.Background()
	nodes, results := onBothNodes(t, func(node nodeServices) error {
		return node.templates.Save(ctx, &entities.DeviceTemplate{ID: 7, Name: node.tenantID})
	})
	for i, node := range nodes {
		require.NoError(t, results[i])
		require.NoError(t, node.templates.Save(ctx, &entities.DeviceTemplate{ID: 7, Name: node.tenantID}), "a reseed")
		stored, err := node.templates.Get(ctx, 7)
		require.NoError(t, err)
		assert.Equal(t, node.tenantID, stored.Name)
		count, err := node.templates.Count(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, count)
	}
}
