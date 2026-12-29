//go:build azurecompute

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

package azure

import (
	"context"
	"errors"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	armcompute "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/internal/quotatest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// quotaCloud is an Azure resource group that keeps its VMs. Like Azure it
// accepts the delete of a VM that is gone.
type quotaCloud struct {
	*fakeARM
	vms       map[string]*armcompute.VirtualMachine
	creates   int
	createErr error
	deleteErr error
}

func newQuotaCloud() *quotaCloud {
	c := &quotaCloud{fakeARM: &fakeARM{}, vms: map[string]*armcompute.VirtualMachine{}}
	c.createVM = func(_ context.Context, name string, params armcompute.VirtualMachine) (*armcompute.VirtualMachine, error) {
		c.creates++
		if c.createErr != nil {
			return nil, c.createErr
		}
		created := managedVM(name)
		created.Tags = params.Tags
		c.vms[name] = created
		return created, nil
	}
	c.getVM = func(_ context.Context, name string) (*armcompute.VirtualMachine, error) {
		if found := c.vms[name]; found != nil {
			return found, nil
		}
		return nil, &azcore.ResponseError{StatusCode: 404, ErrorCode: "ResourceNotFound"}
	}
	c.deleteVM = func(_ context.Context, name string) error {
		if c.deleteErr != nil {
			return c.deleteErr
		}
		delete(c.vms, name)
		return nil
	}
	return c
}

func newQuotaOrchestrator(t *testing.T, cloud *quotaCloud, maxVMs int64) (*AzureOrchestrator, *quotatest.Store) {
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
	assert.Equal(t, 1, cloud.creates, "a refused VM is not created")
}

func TestCreate_ExistingNameRefused(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 2)
	_, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "one"})
	require.NoError(t, err)
	_, err = o.Create(context.Background(), &entities.DeviceProfile{Name: "one"})
	require.ErrorIs(t, err, compute.ErrInstanceAlreadyExists)
	assert.Equal(t, 1, cloud.creates, "the existing VM is not changed")
	store.RequireTaken(t, quota.ResourceVMs, 1)
}

func TestCreate_FailureGivesBack(t *testing.T) {
	refused := errors.New("refused")

	t.Run("the cloud refuses", func(t *testing.T) {
		cloud := newQuotaCloud()
		cloud.createErr = refused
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
		assert.Empty(t, cloud.vms, "the VM is deleted again")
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

	// Another orchestrator knows the VM only from the cloud, as after a restart.
	restarted := newTestOrchestrator(t, cloud)
	restarted.SetQuotaGuard(o.quotaGuard)

	cloud.deleteErr = errors.New("busy")
	require.Error(t, restarted.Delete(context.Background(), "one"))
	store.RequireTaken(t, quota.ResourceVMs, 2)

	cloud.deleteErr = nil
	require.NoError(t, restarted.Delete(context.Background(), "one"))
	require.NoError(t, restarted.Delete(context.Background(), "one"))
	store.RequireTaken(t, quota.ResourceVMs, 1)
}
