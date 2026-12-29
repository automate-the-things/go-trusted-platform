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

// Package quotatest gives the orchestrator tests a tenant with a small quota.
package quotatest

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// Tenant is the tenant of every caller.
const Tenant = "tenant-a"

// Store holds the limits and the usage of Tenant. Set the error fields before
// the call that should fail.
type Store struct {
	// Unavailable is the answer to every read.
	Unavailable error
	// RefuseUsage is the answer to every change of the usage.
	RefuseUsage error

	mu       sync.Mutex
	limits   quota.TenantQuotas
	usage    quota.TenantUsage
	enforcer *quota.Enforcer
}

// New returns the store of a tenant with the given limits, and a guard over it.
func New(t *testing.T, limits map[quota.ResourceType]int64) (*Store, *compute.QuotaGuard) {
	t.Helper()
	s := &Store{}
	for resource, limit := range limits {
		s.limits.SetLimit(resource, limit)
	}
	logger := logging.DefaultLogger()
	var err error
	s.enforcer, err = quota.NewEnforcer(s, logger.Slog())
	require.NoError(t, err)
	return s, compute.NewQuotaGuard(s.enforcer, func(context.Context) (string, error) { return Tenant, nil }, logger)
}

// RequireTaken fails unless the tenant has exactly want of the resource in use
// and nothing of it reserved.
func (s *Store) RequireTaken(t *testing.T, resource quota.ResourceType, want int64) {
	t.Helper()
	s.mu.Lock()
	used, limit := s.usage.GetUsage(resource), s.limits.GetLimit(resource)
	s.mu.Unlock()
	require.Equal(t, want, used, "%s in use", resource)
	require.NoError(t, s.enforcer.CheckQuota(context.Background(), Tenant, resource, limit-want),
		"nothing of %s stays reserved", resource)
}

// GetQuota implements quota.QuotaStore.
func (s *Store) GetQuota(context.Context, string) (*quota.TenantQuotas, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	limits := s.limits
	return &limits, s.Unavailable
}

// UpdateQuota implements quota.QuotaStore.
func (s *Store) UpdateQuota(context.Context, string, *quota.TenantQuotas) error {
	return errors.New("the limits are fixed")
}

// GetUsage implements quota.QuotaStore.
func (s *Store) GetUsage(context.Context, string) (*quota.TenantUsage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	usage := s.usage
	return &usage, s.Unavailable
}

// UpdateUsage implements quota.QuotaStore.
func (s *Store) UpdateUsage(ctx context.Context, _ string, usage *quota.TenantUsage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := errors.Join(ctx.Err(), s.RefuseUsage); err != nil {
		return err
	}
	s.usage = *usage
	return nil
}
