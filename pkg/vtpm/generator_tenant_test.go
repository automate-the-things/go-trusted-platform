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

package vtpm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

func TestGenerateForProfile_ProfilesAreEachTenantsOwn(t *testing.T) {
	gate := make(chan struct{})
	service := newGatedVTPMService(map[uint64]chan struct{}{7: gate})
	gen := newGatedGenerator(t, service)
	profile := &entities.DeviceProfile{ID: 7}
	otherCtx := ContextWithTenant(context.Background(), "tenant-b")

	// Both creations run at once: neither tenant waits for the other's.
	own := generateAsync(tenantCtx(), gen, profile)
	require.Equal(t, uint64(7), <-service.entered)
	other := generateAsync(otherCtx, gen, profile)
	require.Equal(t, uint64(7), <-service.entered)
	close(gate)
	ownResult, otherResult := <-own, <-other
	require.NoError(t, ownResult.err)
	require.NoError(t, otherResult.err)
	require.NotEqual(t, ownResult.instance.ID, otherResult.instance.ID)

	for ctx, want := range map[context.Context]string{
		tenantCtx(): ownResult.instance.ID,
		otherCtx:    otherResult.instance.ID,
	} {
		found, err := gen.GetByProfile(ctx, profile.ID)
		require.NoError(t, err)
		assert.Equal(t, want, found.ID)
		_, err = gen.GenerateForProfile(ctx, profile, nil)
		assert.ErrorIs(t, err, ErrVTPMAlreadyExists{ID: want})
	}

	_, err := gen.GetByProfile(ContextWithTenant(context.Background(), "tenant-c"), profile.ID)
	assert.ErrorIs(t, err, ErrProfileNotAssociated{ProfileID: profile.ID})
}

// A profile without an ID names no device: each machine created for one has its
// own vTPM, and no lookup finds another machine's.
func TestGenerateForProfile_WithoutAProfileIDEachHasItsOwn(t *testing.T) {
	service := newGatedVTPMService(nil)
	gen := newGatedGenerator(t, service)
	gen.SetProfileAssigner(assignFunc(func(context.Context) error {
		t.Error("an EK is assigned to a profile that does not exist")
		return nil
	}))

	first, err := gen.GenerateForProfile(tenantCtx(), &entities.DeviceProfile{Name: "vm"}, nil)
	require.NoError(t, err)
	_, err = gen.GetByProfile(tenantCtx(), 0)
	assert.ErrorIs(t, err, ErrProfileNotAssociated{})
	second, err := gen.GenerateForProfile(tenantCtx(), &entities.DeviceProfile{Name: "vm"}, nil)
	require.NoError(t, err)
	assert.NotEqual(t, first.ID, second.ID)

	require.NoError(t, gen.Delete(tenantCtx(), first.ID))
	_, err = gen.Get(tenantCtx(), second.ID)
	assert.NoError(t, err)
	_, err = gen.GetByProfile(tenantCtx(), 0)
	assert.ErrorIs(t, err, ErrProfileNotAssociated{})
}

// Two creations without a profile ID at once share nothing either.
func TestGenerateForProfile_WithoutAProfileIDNoneIsJoined(t *testing.T) {
	gate := make(chan struct{})
	service := newGatedVTPMService(map[uint64]chan struct{}{0: gate})
	gen := newGatedGenerator(t, service)
	ctx := newWaitSignalContext(tenantCtx())

	one := generateAsync(tenantCtx(), gen, &entities.DeviceProfile{})
	<-service.entered
	two := generateAsync(ctx, gen, &entities.DeviceProfile{})
	select {
	case <-service.entered:
	case <-ctx.waiting:
		t.Error("the second creation waits for the first")
	}
	close(gate)
	first, second := <-one, <-two
	require.NoError(t, first.err)
	require.NoError(t, second.err)
	assert.NotEqual(t, first.instance.ID, second.instance.ID)
}

func TestGenerateForProfile_NoTenantRefused(t *testing.T) {
	service := newGatedVTPMService(nil)
	gen := newGatedGenerator(t, service)

	_, err := gen.GenerateForProfile(context.Background(), &entities.DeviceProfile{ID: 7}, nil)
	assert.ErrorIs(t, err, ErrTenantRequired{})
	_, err = gen.GetByProfile(context.Background(), 7)
	assert.ErrorIs(t, err, ErrTenantRequired{})
	assert.Zero(t, service.bundleCount())
}

// The index a generator builds at the start holds the bundles of every tenant,
// each for its own tenant.
func TestNewGenerator_IndexesEveryTenantsBundles(t *testing.T) {
	svc := newTenantTestService(t)
	for tenant, id := range map[string]string{"tenant-a": "vm-a", "tenant-b": "vm-b"} {
		dir := svc.config.BundlePath(id)
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "tpm"), 0700))
		data, err := json.Marshal(&Manifest{
			Version: ManifestVersion, ID: id, TenantID: tenant, Mode: BundleModePreAssigned,
			EKAlgorithm: EKAlgorithmRSA, DeviceProfileID: 7,
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600))
	}
	gen, err := NewGenerator(&VTPMConfig{StoragePath: t.TempDir()}, svc, nil)
	require.NoError(t, err)

	for tenant, id := range map[string]string{"tenant-a": "vm-a", "tenant-b": "vm-b"} {
		found, err := gen.GetByProfile(ContextWithTenant(context.Background(), tenant), 7)
		require.NoError(t, err)
		assert.Equal(t, id, found.ID)
	}
	_, err = gen.GetByProfile(ContextWithTenant(context.Background(), "tenant-c"), 7)
	assert.ErrorIs(t, err, ErrProfileNotAssociated{ProfileID: 7})
}
