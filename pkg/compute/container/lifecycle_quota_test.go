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
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

const quotaTestTenant = "tenant-a"

// quotaStore holds one tenant's limits and usage. failUsage is the answer to
// every usage update, and fail the answer to every read.
type quotaStore struct {
	mu        sync.Mutex
	limits    quota.TenantQuotas
	usage     quota.TenantUsage
	fail      error
	failUsage error
}

func (s *quotaStore) GetQuota(context.Context, string) (*quota.TenantQuotas, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	limits := s.limits
	return &limits, s.fail
}

func (s *quotaStore) UpdateQuota(context.Context, string, *quota.TenantQuotas) error {
	return errors.New("no test changes the limits")
}

func (s *quotaStore) GetUsage(context.Context, string) (*quota.TenantUsage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	usage := s.usage
	return &usage, s.fail
}

func (s *quotaStore) UpdateUsage(ctx context.Context, _ string, usage *quota.TenantUsage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := errors.Join(ctx.Err(), s.failUsage); err != nil {
		return err
	}
	s.usage = *usage
	return nil
}

type quotaFixture struct {
	*ComputeOrchestrator
	backend  *MockPodmanBackend
	store    *quotaStore
	enforcer *quota.Enforcer
}

// newQuotaFixture is an orchestrator whose caller is of quotaTestTenant, which
// may have maxContainers containers.
func newQuotaFixture(t *testing.T, maxContainers int64) *quotaFixture {
	t.Helper()
	store := &quotaStore{}
	store.limits.SetLimit(quota.ResourceContainers, maxContainers)
	store.limits.SetLimit(quota.ResourceVCPUs, 100)
	store.limits.SetLimit(quota.ResourceMemory, 100000)
	logger := logging.DefaultLogger()
	enforcer, err := quota.NewEnforcer(store, logger.Slog())
	require.NoError(t, err)
	orchestrator, backend := newTestComputeOrchestrator(t, newTestComputeConfig(), false)
	orchestrator.SetQuotaGuard(compute.NewQuotaGuard(enforcer,
		func(context.Context) (string, error) { return quotaTestTenant, nil }, logger))
	return &quotaFixture{ComputeOrchestrator: orchestrator, backend: backend, store: store, enforcer: enforcer}
}

// requireTaken fails unless the tenant has exactly want of the resource in use
// and nothing reserved.
func (f *quotaFixture) requireTaken(t *testing.T, resource quota.ResourceType, want int64) {
	t.Helper()
	f.store.mu.Lock()
	used, limit := f.store.usage.GetUsage(resource), f.store.limits.GetLimit(resource)
	f.store.mu.Unlock()
	require.Equal(t, want, used, "%s in use", resource)
	require.NoError(t, f.enforcer.CheckQuota(context.Background(), quotaTestTenant, resource, limit-want),
		"nothing of %s stays reserved", resource)
}

func TestCreate_AtTheLimitRefused(t *testing.T) {
	f := newQuotaFixture(t, 1)
	_, err := f.Create(context.Background(), testProfile())
	require.NoError(t, err)
	f.requireTaken(t, quota.ResourceContainers, 1)

	_, err = f.Create(context.Background(), testProfile())
	var exceeded quota.ErrQuotaExceeded
	require.ErrorAs(t, err, &exceeded)
	assert.Equal(t, quota.ErrQuotaExceeded{TenantID: quotaTestTenant, Resource: quota.ResourceContainers, Requested: 1}, exceeded)
	assert.Equal(t, 1, f.backend.createCalled, "a refused container is not created")
}

func TestCreate_ReservesDeclaredLimits(t *testing.T) {
	f := newQuotaFixture(t, 1)
	spec := &OrchestratorContainerSpec{Name: "web", Image: "busybox:latest",
		Resources: ResourceConfig{CPULimit: "1.5", MemoryLimit: "1025K"}}
	created, err := f.engine.Create(context.Background(), spec)
	require.NoError(t, err)
	f.requireTaken(t, quota.ResourceVCPUs, 2)
	f.requireTaken(t, quota.ResourceMemory, 2)

	require.NoError(t, f.engine.Remove(context.Background(), created.ID, true))
	f.requireTaken(t, quota.ResourceVCPUs, 0)
	f.requireTaken(t, quota.ResourceMemory, 0)

	for _, limit := range []string{"NaN", "+Inf", "1e30"} {
		spec.Resources.CPULimit = limit
		_, err = f.engine.Create(context.Background(), spec)
		require.ErrorAs(t, err, new(*ResourceValueError), limit)
	}
	f.requireTaken(t, quota.ResourceContainers, 0)
}

func TestCreate_FailureGivesBack(t *testing.T) {
	refused := errors.New("refused")

	t.Run("the backend refuses", func(t *testing.T) {
		f := newQuotaFixture(t, 1)
		f.backend.createError = refused
		_, err := f.Create(context.Background(), testProfile())
		require.ErrorIs(t, err, refused)
		f.requireTaken(t, quota.ResourceContainers, 0)
	})
	t.Run("the request is cancelled", func(t *testing.T) {
		f := newQuotaFixture(t, 1)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		f.backend.createError = ctx.Err()
		_, err := f.Create(ctx, testProfile())
		require.ErrorIs(t, err, context.Canceled)
		f.requireTaken(t, quota.ResourceContainers, 0)
	})
	t.Run("the store does not take the commit", func(t *testing.T) {
		f := newQuotaFixture(t, 1)
		f.store.failUsage = refused
		_, err := f.Create(context.Background(), testProfile())
		require.ErrorIs(t, err, refused)
		assert.Empty(t, f.backend.containers, "the container is removed again")
		f.requireTaken(t, quota.ResourceContainers, 0)
	})
	t.Run("the store does not answer", func(t *testing.T) {
		f := newQuotaFixture(t, math.MaxInt32)
		f.store.fail = refused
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
	f.requireTaken(t, quota.ResourceContainers, 1)

	f.backend.removeError = nil
	require.NoError(t, f.Delete(context.Background(), created.ID))
	require.ErrorIs(t, f.Delete(context.Background(), created.ID), compute.ErrInstanceNotFound)
	f.requireTaken(t, quota.ResourceContainers, 0)

	_, err = f.Create(context.Background(), testProfile())
	require.NoError(t, err, "the freed container can be created again")
}
