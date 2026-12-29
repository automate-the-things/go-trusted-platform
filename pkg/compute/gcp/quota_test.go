//go:build gcpcompute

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

package gcp

import (
	"context"
	"errors"
	"testing"

	computepb "cloud.google.com/go/compute/apiv1/computepb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/googleapi"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/internal/quotatest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// quotaCloud is a GCE zone that keeps its instances.
type quotaCloud struct {
	*fakeGCE
	instances map[string]*computepb.Instance
	inserts   int
	insertErr error
	deleteErr error
}

func newQuotaCloud() *quotaCloud {
	c := &quotaCloud{fakeGCE: &fakeGCE{}, instances: map[string]*computepb.Instance{}}
	c.insertInstance = func(_ context.Context, in *computepb.Instance) (*computepb.Instance, error) {
		c.inserts++
		if c.insertErr != nil {
			return nil, c.insertErr
		}
		created := runningInstance(in.GetName())
		created.Description = in.Description
		c.instances[in.GetName()] = created
		return created, nil
	}
	c.getInstance = func(_ context.Context, name string) (*computepb.Instance, error) {
		if found := c.instances[name]; found != nil {
			return found, nil
		}
		return nil, &googleapi.Error{Code: 404, Message: "notFound"}
	}
	c.deleteInstance = func(_ context.Context, name string) error {
		if c.deleteErr != nil {
			return c.deleteErr
		}
		if c.instances[name] == nil {
			return &googleapi.Error{Code: 404, Message: "notFound"}
		}
		delete(c.instances, name)
		return nil
	}
	return c
}

func newQuotaOrchestrator(t *testing.T, cloud *quotaCloud, maxVMs int64) (*GCPOrchestrator, *quotatest.Store) {
	t.Helper()
	store, guard := quotatest.New(t, map[quota.ResourceType]int64{quota.ResourceVMs: maxVMs})
	o := newTestOrchestrator(t, cloud)
	o.SetQuotaGuard(guard)
	return o, store
}

func TestCreate_AtTheLimitRefused(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 1)
	_, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "one"})
	require.NoError(t, err)
	store.RequireTaken(t, quota.ResourceVMs, 1)

	_, err = o.Create(context.Background(), &entities.DeviceProfile{Name: "two"})
	require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
	assert.Equal(t, 1, cloud.inserts, "a refused instance is not created")
}

func TestCreate_FailureGivesBack(t *testing.T) {
	refused := errors.New("refused")

	t.Run("the cloud refuses", func(t *testing.T) {
		cloud := newQuotaCloud()
		cloud.insertErr = refused
		o, store := newQuotaOrchestrator(t, cloud, 1)
		_, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "one"})
		require.ErrorIs(t, err, refused)
		store.RequireTaken(t, quota.ResourceVMs, 0)
	})
	t.Run("the store does not take the commit", func(t *testing.T) {
		cloud := newQuotaCloud()
		o, store := newQuotaOrchestrator(t, cloud, 1)
		store.RefuseUsage = refused
		_, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "one"})
		require.ErrorIs(t, err, refused)
		assert.Empty(t, cloud.instances, "the instance is deleted again")
		store.RequireTaken(t, quota.ResourceVMs, 0)
	})
}

func TestDelete_FreesOnce(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 2)
	for _, name := range []string{"one", "two"} {
		_, err := o.Create(context.Background(), &entities.DeviceProfile{Name: name})
		require.NoError(t, err)
	}

	// Another orchestrator knows the instance only from the cloud, as after a
	// restart.
	restarted := newTestOrchestrator(t, cloud)
	restarted.SetQuotaGuard(o.quotaGuard)

	cloud.deleteErr = errors.New("busy")
	require.Error(t, restarted.Delete(context.Background(), "one"))
	store.RequireTaken(t, quota.ResourceVMs, 2)

	cloud.deleteErr = nil
	require.NoError(t, restarted.Delete(context.Background(), "one"))
	require.Error(t, restarted.Delete(context.Background(), "one"))
	store.RequireTaken(t, quota.ResourceVMs, 1)

	// An instance somebody else described holds nothing.
	cloud.instances["two"].Description = ptr("build host")
	require.NoError(t, restarted.Delete(context.Background(), "two"))
	store.RequireTaken(t, quota.ResourceVMs, 1)
}
