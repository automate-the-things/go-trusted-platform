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

package container

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/internal/quotatest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/podman"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

type quotaFixture struct {
	*ComputeOrchestrator
	*quotatest.Store
	backend *MockPodmanBackend
}

// newQuotaFixture is an orchestrator whose caller may have maxContainers
// containers.
func newQuotaFixture(t *testing.T, maxContainers int64) *quotaFixture {
	t.Helper()
	store, guard := quotatest.New(t, map[quota.ResourceType]int64{
		quota.ResourceContainers: maxContainers,
		quota.ResourceVCPUs:      100,
		quota.ResourceMemory:     100000,
	})
	orchestrator, backend := newTestComputeOrchestrator(t, newTestComputeConfig(), false)
	require.True(t, computequota.Install(orchestrator, guard))
	return &quotaFixture{ComputeOrchestrator: orchestrator, Store: store, backend: backend}
}

func TestCreate_AtTheLimitRefused(t *testing.T) {
	f := newQuotaFixture(t, 1)
	_, err := f.Create(context.Background(), testProfile())
	require.NoError(t, err)
	f.RequireTaken(t, quota.ResourceContainers, 1)

	_, err = f.Create(context.Background(), testProfile())
	var exceeded quota.ErrQuotaExceeded
	require.ErrorAs(t, err, &exceeded)
	assert.Equal(t, quota.ErrQuotaExceeded{TenantID: quotatest.Tenant, Resource: quota.ResourceContainers, Requested: 1}, exceeded)
	assert.Equal(t, 1, f.backend.createCalled, "a refused container is not created")
}

func TestCreate_ReservesDeclaredLimits(t *testing.T) {
	f := newQuotaFixture(t, 1)
	spec := &OrchestratorContainerSpec{Name: "web", Image: "busybox:latest",
		Resources: ResourceConfig{CPULimit: "1.5", MemoryLimit: "1025K"}}
	created, err := f.engine.Create(context.Background(), spec)
	require.NoError(t, err)
	f.RequireTaken(t, quota.ResourceVCPUs, 2)
	f.RequireTaken(t, quota.ResourceMemory, 2)

	require.NoError(t, f.engine.Remove(context.Background(), created.ID, true))
	f.RequireTaken(t, quota.ResourceVCPUs, 0)
	f.RequireTaken(t, quota.ResourceMemory, 0)

	// The runtime would take the last two for no limit at all.
	for _, limit := range []string{"NaN", "+Inf", "1e30", "0.000001", "0.00999"} {
		spec.Resources.CPULimit = limit
		_, err = f.engine.Create(context.Background(), spec)
		require.ErrorAs(t, err, new(*ResourceValueError), limit)
	}
	f.RequireTaken(t, quota.ResourceContainers, 0)
	assert.Equal(t, 1, f.backend.createCalled, "a refused limit creates nothing")
}

func TestCreate_FailureGivesBack(t *testing.T) {
	refused := errors.New("refused")

	t.Run("the backend refuses", func(t *testing.T) {
		f := newQuotaFixture(t, 1)
		f.backend.createError = refused
		_, err := f.Create(context.Background(), testProfile())
		require.ErrorIs(t, err, refused)
		f.RequireTaken(t, quota.ResourceContainers, 0)
	})
	t.Run("the request is cancelled", func(t *testing.T) {
		f := newQuotaFixture(t, 1)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		f.backend.createError = ctx.Err()
		_, err := f.Create(ctx, testProfile())
		require.ErrorIs(t, err, context.Canceled)
		f.RequireTaken(t, quota.ResourceContainers, 0)
	})
	t.Run("the store does not take the commit", func(t *testing.T) {
		f := newQuotaFixture(t, 1)
		f.RefuseUsage = refused
		_, err := f.Create(context.Background(), testProfile())
		require.ErrorIs(t, err, refused)
		assert.Empty(t, f.backend.containers, "the container is removed again")
		f.RequireTaken(t, quota.ResourceContainers, 0)
	})
	t.Run("the store does not answer", func(t *testing.T) {
		f := newQuotaFixture(t, 1)
		f.Unavailable = refused
		_, err := f.Create(context.Background(), testProfile())
		require.ErrorAs(t, err, new(quota.ErrStoreFailed))
		assert.Zero(t, f.backend.createCalled)
	})
}

// restarted is a new daemon on the same host: it knows no container and shares
// only the backend and the quota store.
func (f *quotaFixture) restarted(t *testing.T) *Orchestrator {
	t.Helper()
	engine, err := NewOrchestrator(OrchestratorConfig{Logger: slog.Default()}, WithPodmanBackend(f.backend))
	require.NoError(t, err)
	require.True(t, computequota.Install(engine, f.Guard(t, quotatest.Caller)))
	return engine
}

func boundedSpec(name string) *OrchestratorContainerSpec {
	return &OrchestratorContainerSpec{Name: name, Image: "busybox:latest",
		Resources: ResourceConfig{CPULimit: "1", MemoryLimit: "64M"}}
}

func TestCreate_NoPullBeforeTheReservation(t *testing.T) {
	f := newQuotaFixture(t, 1)
	images, err := NewImageManager(ImageManagerConfig{Logger: slog.Default()}, WithPodmanForImages(f.backend))
	require.NoError(t, err)
	f.engine.imageManager = images

	_, err = f.engine.Create(context.Background(), boundedSpec("first"))
	require.NoError(t, err)
	require.Equal(t, 1, f.backend.pullCalled, "an admitted create pulls its image")

	_, err = f.engine.Create(context.Background(), boundedSpec("second"))
	require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
	assert.Equal(t, 1, f.backend.pullCalled, "a refused create pulls nothing")
}

func TestCreate_WithoutLimitsRefused(t *testing.T) {
	f := newQuotaFixture(t, 1)
	_, err := f.engine.Create(context.Background(), &OrchestratorContainerSpec{Name: "web", Image: "busybox:latest"})
	require.ErrorAs(t, err, new(computequota.ErrAmountUnknown))
	assert.Zero(t, f.backend.createCalled)
	f.RequireTaken(t, quota.ResourceContainers, 0)
}

func TestRemove_ByNameFrees(t *testing.T) {
	f := newQuotaFixture(t, 1)
	created, err := f.engine.Create(context.Background(), boundedSpec("web"))
	require.NoError(t, err)

	require.NoError(t, f.engine.Remove(context.Background(), "web", true))
	f.RequireTaken(t, quota.ResourceContainers, 0)
	f.RequireTaken(t, quota.ResourceVCPUs, 0)
	_, err = f.engine.Get(context.Background(), created.ID)
	require.ErrorIs(t, err, ErrContainerNotFound, "nothing is remembered under its ID")
	require.ErrorIs(t, f.engine.Remove(context.Background(), created.ID, true), ErrContainerNotFound)
	f.RequireTaken(t, quota.ResourceContainers, 0)

	_, err = f.engine.Create(context.Background(), boundedSpec("web"))
	require.NoError(t, err)
	f.RequireTaken(t, quota.ResourceContainers, 1)
}

func TestRemove_StoreDownIsMadeGood(t *testing.T) {
	for name, restart := range map[string]bool{"at the next create": false, "after a restart": true} {
		t.Run(name, func(t *testing.T) {
			f := newQuotaFixture(t, 1)
			engine := f.engine
			created, err := engine.Create(context.Background(), boundedSpec("first"))
			require.NoError(t, err)

			f.Unavailable = errors.New("down")
			require.ErrorAs(t, engine.Remove(context.Background(), created.ID, true), new(quota.ErrStoreFailed))
			assert.Zero(t, f.backend.removeCalled, "the store has no record of the delete, so nothing is removed")
			f.Unavailable = nil
			f.RequireTaken(t, quota.ResourceContainers, 1)

			f.FailAfter(t, 1, errors.New("down"))
			require.NoError(t, engine.Remove(context.Background(), created.ID, true))
			f.FailUpdate = nil
			f.RequireHeld(t, quota.ResourceContainers, 1)

			if restart {
				engine = f.restarted(t)
				f.Expire(t)
			}
			_, err = engine.Create(context.Background(), boundedSpec("second"))
			require.NoError(t, err, "the removed container's amounts were returned")
			f.RequireTaken(t, quota.ResourceContainers, 1)
		})
	}
}

func TestRestart_ContainersKeepTheirQuota(t *testing.T) {
	f := newQuotaFixture(t, 1)
	created, err := f.engine.Create(context.Background(), boundedSpec("first"))
	require.NoError(t, err)

	engine := f.restarted(t)
	f.Expire(t)
	_, err = engine.Create(context.Background(), boundedSpec("second"))
	require.ErrorAs(t, err, new(quota.ErrQuotaExceeded), "the container is still there")
	f.RequireTaken(t, quota.ResourceContainers, 1)

	_, err = engine.Get(context.Background(), created.ID)
	require.NoError(t, err)
	require.NoError(t, engine.Remove(context.Background(), created.ID, true))
	f.RequireTaken(t, quota.ResourceContainers, 0)
}

// storedBackend is the embedded runtime over the container storage in dir, as a
// daemon that starts finds it.
func storedBackend(t *testing.T, dir string) PodmanBackend {
	t.Helper()
	runtime := filepath.Join(dir, "oci-runtime")
	require.NoError(t, os.WriteFile(runtime, []byte("#!/bin/sh\nexit 1\n"), 0o755))
	config := podman.DefaultManagerConfig()
	config.Runtime.Root, config.Runtime.RunRoot = filepath.Join(dir, "root"), filepath.Join(dir, "run")
	config.Runtime.TmpDir, config.Runtime.StaticDir = filepath.Join(dir, "tmp"), filepath.Join(dir, "static")
	config.Runtime.VolumePath, config.Runtime.ImageStorePath = filepath.Join(dir, "volumes"), filepath.Join(dir, "images")
	config.Runtime.OCIRuntime = runtime
	manager, err := podman.NewPodmanManager(config)
	require.NoError(t, err)
	backend := NewEmbeddedPodmanAdapter(manager)
	require.NoError(t, backend.Connect(context.Background()))
	return backend
}

// A daemon that starts has no container in memory. Those on disk are still
// there, so their amounts stay taken until they are removed.
func TestRestart_StoredContainersKeepTheirQuota(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	store, guard := quotatest.New(t, map[quota.ResourceType]int64{
		quota.ResourceContainers: 1, quota.ResourceVCPUs: 1, quota.ResourceMemory: 64,
	})
	start := func(guard *computequota.Guard) *Orchestrator {
		engine, err := NewOrchestrator(OrchestratorConfig{Logger: slog.Default()}, WithPodmanBackend(storedBackend(t, dir)))
		require.NoError(t, err)
		require.True(t, computequota.Install(engine, guard))
		return engine
	}
	created, err := start(guard).Create(ctx, boundedSpec("first"))
	require.NoError(t, err)

	engine := start(store.Guard(t, quotatest.Caller))
	store.Expire(t)
	_, err = engine.Create(ctx, boundedSpec("second"))
	require.ErrorAs(t, err, new(quota.ErrQuotaExceeded), "the container is still there")
	store.RequireTaken(t, quota.ResourceContainers, 1)

	_, err = engine.Get(ctx, created.ID)
	require.NoError(t, err)
	require.NoError(t, engine.Remove(ctx, created.ID, true))
	store.RequireTaken(t, quota.ResourceContainers, 0)
	left, err := storedBackend(t, dir).ListContainers(ctx, true)
	require.NoError(t, err)
	assert.Empty(t, left)
}

func TestRestart_RemovesAnUnfinishedContainer(t *testing.T) {
	ctx := context.Background()
	f := newQuotaFixture(t, 1)
	hold, err := f.engine.quotaGuard.Reserve(ctx, computequota.KindContainer, "lost", 1, 64, 0)
	require.NoError(t, err)
	lost, err := f.backend.CreateContainer(ctx, &PodmanContainerConfig{Name: "lost", Labels: quotaLabels(nil, hold.Ref())})
	require.NoError(t, err)

	engine := f.restarted(t)
	f.Expire(t)
	_, err = engine.Create(ctx, boundedSpec("next"))
	require.NoError(t, err)
	assert.NotContains(t, f.backend.containers, lost.ID, "nobody was given this container")
	f.RequireTaken(t, quota.ResourceContainers, 1)
}

// A tenant can still delete an instance of the daemon that ran before, which
// frees its amounts.
func TestRestart_InstanceIsDeletedByItsID(t *testing.T) {
	ctx := context.Background()
	f := newQuotaFixture(t, 1)
	created, err := f.Create(ctx, testProfile())
	require.NoError(t, err)

	engine, err := NewOrchestrator(OrchestratorConfig{Logger: slog.Default()}, WithPodmanBackend(f.backend))
	require.NoError(t, err)
	restarted, err := NewComputeOrchestrator(newTestComputeConfig(), logging.DefaultLogger(), WithComputeEngine(engine))
	require.NoError(t, err)
	require.True(t, computequota.Install(restarted, f.Guard(t, quotatest.Caller)))

	require.NoError(t, restarted.Delete(ctx, created.ID))
	assert.Empty(t, f.backend.containers)
	f.RequireTaken(t, quota.ResourceContainers, 0)
}

func TestRemove_Frees(t *testing.T) {
	f := newQuotaFixture(t, 1)
	created, err := f.Create(context.Background(), testProfile())
	require.NoError(t, err)

	f.backend.removeError = errors.New("busy")
	require.Error(t, f.Delete(context.Background(), created.ID))
	f.RequireTaken(t, quota.ResourceContainers, 1)

	f.backend.removeError = nil
	require.NoError(t, f.Delete(context.Background(), created.ID))
	require.ErrorIs(t, f.Delete(context.Background(), created.ID), compute.ErrInstanceNotFound)
	f.RequireTaken(t, quota.ResourceContainers, 0)

	_, err = f.Create(context.Background(), testProfile())
	require.NoError(t, err, "the freed container can be created again")
}
