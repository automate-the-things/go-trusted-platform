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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/internal/quotatest"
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
	orchestrator.SetQuotaGuard(guard)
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

	for _, limit := range []string{"NaN", "+Inf", "1e30"} {
		spec.Resources.CPULimit = limit
		_, err = f.engine.Create(context.Background(), spec)
		require.ErrorAs(t, err, new(*ResourceValueError), limit)
	}
	f.RequireTaken(t, quota.ResourceContainers, 0)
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
