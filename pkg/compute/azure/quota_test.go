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
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	azfake "github.com/Azure/azure-sdk-for-go/sdk/azcore/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	armcompute "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/internal/quotatest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// vmDiskGB is the OS disk and the data disk of the test's image.
const vmDiskGB = 50

// quotaCloud is a cloud that keeps its VMs. Like Azure it
// accepts the delete of a VM that is gone.
type quotaCloud struct {
	*fakeARM
	mu         sync.Mutex
	vms        map[string]*armcompute.VirtualMachine
	creates    int
	createErr  error  // answered instead of creating
	lostAnswer error  // answered after creating
	created    func() // called after creating
	getErr     error
	deleteErr  error
	readers    int           // lookups that wait for each other
	allRead    chan struct{} // closed by the last of them
}

// holdReaders makes the next n lookups answer only once all of them have read.
func (c *quotaCloud) holdReaders(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readers, c.allRead = n, make(chan struct{})
}

func (c *quotaCloud) awaitReaders() {
	c.mu.Lock()
	allRead := c.allRead
	if c.readers == 0 {
		c.mu.Unlock()
		return
	}
	if c.readers--; c.readers == 0 {
		close(allRead)
	}
	c.mu.Unlock()
	<-allRead
}

func vmSKU(cpus, memoryGB string) []*armcompute.ResourceSKU {
	return []*armcompute.ResourceSKU{
		{ResourceType: to.Ptr("disks"), Name: to.Ptr("Standard_D2s_v5")},
		{ResourceType: to.Ptr("virtualMachines"), Name: to.Ptr("Standard_D2s_v5"), Capabilities: []*armcompute.ResourceSKUCapabilities{
			{Name: to.Ptr("vCPUs"), Value: to.Ptr(cpus)}, {Name: to.Ptr("MemoryGB"), Value: to.Ptr(memoryGB)},
		}},
	}
}

func newQuotaCloud() *quotaCloud {
	c := &quotaCloud{fakeARM: &fakeARM{}, vms: map[string]*armcompute.VirtualMachine{}}
	c.listSKUs = func(context.Context, string) ([]*armcompute.ResourceSKU, error) { return vmSKU("2", "8"), nil }
	c.imageDisks = func(context.Context, *armcompute.ImageReference) (imageDisks, error) {
		return imageDisks{osGB: 30, dataGB: map[int32]int32{0: 20}}, nil
	}
	c.createVM = func(_ context.Context, name string, params armcompute.VirtualMachine) (*armcompute.VirtualMachine, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.creates++
		if c.createErr != nil {
			return nil, c.createErr
		}
		if c.vms[name] != nil {
			return nil, &rejectedError{err: &azcore.ResponseError{StatusCode: http.StatusPreconditionFailed}}
		}
		created := managedVM(name)
		created.Properties.VMID = to.Ptr(name + "-" + strconv.Itoa(c.creates))
		created.Tags = params.Tags
		created.Properties.StorageProfile = params.Properties.StorageProfile
		c.vms[name] = created
		if c.created != nil {
			c.created()
		}
		if c.lostAnswer != nil {
			return nil, c.lostAnswer
		}
		return created, nil
	}
	c.getVM = func(ctx context.Context, name string) (*armcompute.VirtualMachine, error) {
		defer c.awaitReaders()
		c.mu.Lock()
		defer c.mu.Unlock()
		if err := errors.Join(ctx.Err(), c.getErr); err != nil {
			return nil, err
		}
		if found := c.vms[name]; found != nil {
			return found, nil
		}
		return nil, &azcore.ResponseError{StatusCode: http.StatusNotFound}
	}
	c.deleteVM = func(_ context.Context, name string) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.deleteErr != nil {
			return c.deleteErr
		}
		delete(c.vms, name)
		return nil
	}
	return c
}

var unknownSizes = map[string]func(c *quotaCloud){
	"VM size not listed": func(c *quotaCloud) { c.listSKUs = nil },
	"VM size without memory": func(c *quotaCloud) {
		c.listSKUs = func(context.Context, string) ([]*armcompute.ResourceSKU, error) { return vmSKU("2", ""), nil }
	},
	"VM size unanswered": func(c *quotaCloud) {
		c.listSKUs = func(context.Context, string) ([]*armcompute.ResourceSKU, error) { return nil, errUnreachable }
	},
	"image without a size": func(c *quotaCloud) { c.imageDisks = nil },
	"data disk without a size": func(c *quotaCloud) {
		c.imageDisks = func(context.Context, *armcompute.ImageReference) (imageDisks, error) {
			return imageDisks{osGB: 30, dataGB: map[int32]int32{1: 0}}, nil
		}
	},
	"image unanswered": func(c *quotaCloud) {
		c.imageDisks = func(context.Context, *armcompute.ImageReference) (imageDisks, error) {
			return imageDisks{}, errUnreachable
		}
	},
}

var errUnreachable = errors.New("no answer")

func profileOf(name string) *entities.DeviceProfile { return &entities.DeviceProfile{Name: name} }

func newQuotaOrchestrator(t *testing.T, cloud *quotaCloud, maxVMs int64) (*AzureOrchestrator, *quotatest.Store) {
	t.Helper()
	store, guard := quotatest.New(t, map[quota.ResourceType]int64{
		quota.ResourceVMs: maxVMs, quota.ResourceVCPUs: 4, quota.ResourceMemory: 16384, quota.ResourceDisk: 100,
	})
	o := newTestOrchestrator(t, cloud)
	require.True(t, computequota.Install(o, guard))
	return o, store
}

// restart is another daemon, or the same one after a restart: it knows the VMs
// and the quota only from the cloud and the store.
func restart(t *testing.T, cloud *quotaCloud, store *quotatest.Store) *AzureOrchestrator {
	t.Helper()
	o := newTestOrchestrator(t, cloud)
	require.True(t, computequota.Install(o, store.Guard(t, quotatest.Caller)))
	return o
}

// requireVMs fails unless the tenant takes what n VMs of the test's size do.
func requireVMs(t *testing.T, store *quotatest.Store, n int64) {
	t.Helper()
	store.RequireTaken(t, quota.ResourceVMs, n)
	store.RequireTaken(t, quota.ResourceVCPUs, 2*n)
	store.RequireTaken(t, quota.ResourceMemory, 8192*n)
	store.RequireTaken(t, quota.ResourceDisk, vmDiskGB*n)
}

func TestCreate_AtTheLimitRefused(t *testing.T) {
	for name, maxVMs := range map[string]int64{"of VMs": 1, "of vCPUs and memory": 10} {
		t.Run(name, func(t *testing.T) {
			cloud := newQuotaCloud()
			o, store := newQuotaOrchestrator(t, cloud, maxVMs)
			fits := min(maxVMs, 2)
			for i := range fits {
				_, err := o.Create(context.Background(), profileOf(string(rune('a'+i))))
				require.NoError(t, err)
			}
			requireVMs(t, store, fits)

			_, err := o.Create(context.Background(), profileOf("more"))
			require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
			assert.EqualValues(t, fits, cloud.creates, "a refused VM is not created")
			requireVMs(t, store, fits)
		})
	}
}

func TestCreate_UnknownSizeRefused(t *testing.T) {
	for name, forget := range unknownSizes {
		t.Run(name, func(t *testing.T) {
			cloud := newQuotaCloud()
			forget(cloud)
			o, store := newQuotaOrchestrator(t, cloud, 1)
			_, err := o.Create(context.Background(), profileOf("one"))
			require.ErrorAs(t, err, new(computequota.ErrAmountUnknown))
			assert.Zero(t, cloud.creates)
			requireVMs(t, store, 0)
		})
	}
}

func TestCreate_FailureGivesBack(t *testing.T) {
	t.Run("the cloud refuses", func(t *testing.T) {
		cloud := newQuotaCloud()
		cloud.createErr = &rejectedError{err: errUnreachable}
		o, store := newQuotaOrchestrator(t, cloud, 1)
		_, err := o.Create(context.Background(), profileOf("one"))
		require.ErrorIs(t, err, errUnreachable)
		requireVMs(t, store, 0)
	})
	t.Run("the store does not take the commit", func(t *testing.T) {
		cloud := newQuotaCloud()
		o, store := newQuotaOrchestrator(t, cloud, 1)
		store.RefuseUsage = errUnreachable
		_, err := o.Create(context.Background(), profileOf("one"))
		require.ErrorIs(t, err, errUnreachable)
		assert.Empty(t, cloud.vms, "the VM is deleted again")
		requireVMs(t, store, 0)
	})
	t.Run("the VM of a lost answer is deleted", func(t *testing.T) {
		cloud := newQuotaCloud()
		cloud.lostAnswer = errUnreachable
		o, store := newQuotaOrchestrator(t, cloud, 1)
		ctx, cancel := context.WithCancel(context.Background())
		cloud.created = cancel
		_, err := o.Create(ctx, profileOf("one"))
		require.ErrorIs(t, err, errUnreachable)
		assert.Empty(t, cloud.vms)
		requireVMs(t, store, 0)
	})
}

// The quota stays taken while the cloud may still have the VM.
func TestCreate_FailureKeepsWhatMayExist(t *testing.T) {
	for name, fail := range map[string]func(c *quotaCloud, s *quotatest.Store){
		"no answer and no VM yet": func(c *quotaCloud, _ *quotatest.Store) { c.createErr = errUnreachable },
		"no answer and no lookup": func(c *quotaCloud, _ *quotatest.Store) { c.lostAnswer, c.getErr = errUnreachable, errUnreachable },
		"the VM is not deleted":   func(c *quotaCloud, s *quotatest.Store) { s.RefuseUsage, c.deleteErr = errUnreachable, errUnreachable },
	} {
		t.Run(name, func(t *testing.T) {
			cloud := newQuotaCloud()
			o, store := newQuotaOrchestrator(t, cloud, 1)
			fail(cloud, store)
			_, err := o.Create(context.Background(), profileOf("one"))
			require.ErrorIs(t, err, errUnreachable)
			store.RequireHeld(t, quota.ResourceVMs, 1)
			creates := cloud.creates

			cloud.createErr, cloud.lostAnswer, cloud.getErr, cloud.deleteErr, store.RefuseUsage = nil, nil, nil, nil, nil
			_, err = o.Create(context.Background(), profileOf("two"))
			require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
			assert.Equal(t, creates, cloud.creates)

			// Once the cloud is known not to have it, it is returned.
			clear(cloud.vms)
			store.Expire(t)
			_, err = o.Create(context.Background(), profileOf("two"))
			require.NoError(t, err)
			requireVMs(t, store, 1)
		})
	}
}

func TestDelete_ConcurrentFreeOnce(t *testing.T) {
	ctx := context.Background()
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 2)
	for _, name := range []string{"one", "two"} {
		_, err := o.Create(ctx, profileOf(name))
		require.NoError(t, err)
	}

	// Every deleter has read the VM before the first one deletes it.
	deleters := []*AzureOrchestrator{o, o, restart(t, cloud, store), restart(t, cloud, store)}
	cloud.holdReaders(len(deleters))
	errs := make([]error, len(deleters))
	var wg sync.WaitGroup
	for i, deleter := range deleters {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = deleter.Delete(ctx, "one")
		}()
	}
	wg.Wait()
	require.NoError(t, errors.Join(errs...))
	requireVMs(t, store, 1)
}

// The disks are as large as reserved and do not outlive the VM.
func TestCreate_DisksAreTheReservedOnes(t *testing.T) {
	cloud := newQuotaCloud()
	o, _ := newQuotaOrchestrator(t, cloud, 1)
	_, err := o.Create(context.Background(), profileOf("one"))
	require.NoError(t, err)
	made := cloud.vms["one"].Properties.StorageProfile
	assert.EqualValues(t, 30, *made.OSDisk.DiskSizeGB)
	assert.Equal(t, armcompute.DiskDeleteOptionTypesDelete, *made.OSDisk.DeleteOption)
	require.Len(t, made.DataDisks, 1)
	assert.EqualValues(t, 20, *made.DataDisks[0].DiskSizeGB)
	assert.Equal(t, armcompute.DiskDeleteOptionTypesDelete, *made.DataDisks[0].DeleteOption)
}

func TestCreate_ExistingNameRefused(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 2)
	_, err := o.Create(context.Background(), profileOf("one"))
	require.NoError(t, err)
	first := cloud.vms["one"]
	_, err = o.Create(context.Background(), profileOf("one"))
	require.ErrorIs(t, err, compute.ErrInstanceAlreadyExists)
	assert.Same(t, first, cloud.vms["one"], "the existing VM is not changed")
	requireVMs(t, store, 1)
}

// Of concurrent creates of one name, one makes the VM and is charged.
func TestCreate_SameNameConcurrently(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 2)
	creators := []*AzureOrchestrator{o, restart(t, cloud, store)}
	errs := make([]error, len(creators))
	var wg sync.WaitGroup
	for i, creator := range creators {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = creator.Create(context.Background(), profileOf("one"))
		}()
	}
	wg.Wait()
	if errs[0] == nil {
		errs[0], errs[1] = errs[1], errs[0]
	}
	require.ErrorIs(t, errs[0], compute.ErrInstanceAlreadyExists)
	require.NoError(t, errs[1])
	requireVMs(t, store, 1)
}

// A repeated request finds the VM its first attempt made.
func TestCreate_RepeatedRequestFindsItsOwnVM(t *testing.T) {
	cloud := newQuotaCloud()
	cloud.lostAnswer = &rejectedError{err: &azcore.ResponseError{StatusCode: http.StatusPreconditionFailed}}
	o, store := newQuotaOrchestrator(t, cloud, 1)
	_, err := o.Create(context.Background(), profileOf("one"))
	require.Error(t, err)
	assert.Empty(t, cloud.vms)
	requireVMs(t, store, 0)
}

// The VM has been deleted and its name used again when a delayed delete goes on.
func TestDelete_LeavesALaterVMOfTheName(t *testing.T) {
	ctx := context.Background()
	for name, looks := range map[string]int{"while it takes the lease": 2, "just before the request": 3} {
		t.Run(name, func(t *testing.T) {
			cloud := newQuotaCloud()
			o, store := newQuotaOrchestrator(t, cloud, 1)
			_, err := o.Create(ctx, profileOf("one"))
			require.NoError(t, err)

			read := cloud.getVM
			cloud.getVM = func(ctx context.Context, name string) (*armcompute.VirtualMachine, error) {
				if looks--; looks > 0 {
					return read(ctx, name)
				}
				if looks == 0 {
					cloud.vms[name] = managedVM(name)
				}
				return read(ctx, name)
			}
			require.NoError(t, restart(t, cloud, store).Delete(ctx, "one"))
			require.Contains(t, cloud.vms, "one", "the later VM stays")
			requireVMs(t, store, 0)
		})
	}
}

// The roll-back of a create whose commit failed has looked at its VM and is
// about to delete the name. Until it has, no other delete can free the name for
// a new VM, which the roll-back would remove.
func TestCreate_RollBackLeavesALaterVMOfTheName(t *testing.T) {
	ctx := context.Background()
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 2)
	other := restart(t, cloud, store)
	store.RefuseUsage = errUnreachable

	remove, first := cloud.deleteVM, true
	var later *armcompute.VirtualMachine
	cloud.deleteVM = func(ctx context.Context, name string) error {
		if !first {
			return remove(ctx, name)
		}
		first = false
		store.RefuseUsage = nil
		short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		assert.ErrorAs(t, other.Delete(short, name), new(computequota.ErrDeleteRunning))
		if _, err := other.Create(ctx, profileOf(name)); err == nil {
			later = cloud.vms[name]
		}
		return remove(ctx, name)
	}
	_, err := o.Create(ctx, profileOf("one"))
	require.ErrorIs(t, err, errUnreachable)
	if later != nil {
		require.Same(t, later, cloud.vms["one"], "the later VM stays")
	}
	assert.Empty(t, cloud.vms, "the VM of the failed create is deleted")
	requireVMs(t, store, 0)
}

// Another node returned the allocation before the commit: nothing counts the
// VM, so it does not stay.
func TestCreate_RollBackWithoutAnAllocation(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 1)
	cloud.created = func() {
		hold, err := store.Guard(t, quotatest.Caller).HoldOf(computequota.KindVM, "one", tagValue(cloud.vms["one"].Tags, quotaTagKey))
		if assert.NoError(t, err) {
			hold.GiveBack(context.Background())
		}
	}
	_, err := o.Create(context.Background(), profileOf("one"))
	require.Error(t, err)
	assert.Empty(t, cloud.vms)
	requireVMs(t, store, 0)
}

// Without its unique ID a VM cannot be told from a later one of its name.
func TestDelete_WithoutAnIDRefused(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 1)
	_, err := o.Create(context.Background(), profileOf("one"))
	require.NoError(t, err)
	cloud.vms["one"].Properties.VMID = nil
	require.ErrorIs(t, o.Delete(context.Background(), "one"), errIDNotReported)
	assert.Contains(t, cloud.vms, "one")
	requireVMs(t, store, 1)
}

// What Azure accepts is visible before another node may decide the quota.
func TestCreate_RequestEndsWithTheReservation(t *testing.T) {
	cloud := newQuotaCloud()
	o, _ := newQuotaOrchestrator(t, cloud, 1)
	create, bounded := cloud.createVM, false
	cloud.createVM = func(ctx context.Context, name string, params armcompute.VirtualMachine) (*armcompute.VirtualMachine, error) {
		_, bounded = ctx.Deadline()
		return create(ctx, name, params)
	}
	_, err := o.Create(context.Background(), profileOf("one"))
	require.NoError(t, err)
	assert.True(t, bounded)
}

// Only the request is bounded: a create Azure works on for longer than a
// reservation stands succeeds, and stays charged meanwhile.
func TestCreate_AcceptedMayTakeLong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cloud := newQuotaCloud()
		o, store := newQuotaOrchestrator(t, cloud, 1)
		elsewhere := restart(t, cloud, store)
		cloud.operation = func(ctx context.Context) error {
			for range 20 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(time.Minute):
				}
				for _, r := range store.Record(t).Reservations {
					assert.True(t, r.ExpiresAt.After(time.Now()))
				}
				_, err := elsewhere.Create(context.Background(), profileOf("two"))
				assert.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
			}
			return nil
		}
		_, err := o.Create(context.Background(), profileOf("one"))
		require.NoError(t, err)
		requireVMs(t, store, 1)
	})
}

func TestDelete_FreesOnce(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 2)
	for _, name := range []string{"one", "two"} {
		_, err := o.Create(context.Background(), profileOf(name))
		require.NoError(t, err)
	}
	restarted := restart(t, cloud, store)

	cloud.deleteErr = errors.New("busy: vm-404")
	require.Error(t, restarted.Delete(context.Background(), "one"))
	requireVMs(t, store, 2)

	cloud.deleteErr = nil
	require.NoError(t, restarted.Delete(context.Background(), "one"))
	require.NoError(t, restarted.Delete(context.Background(), "one"))
	requireVMs(t, store, 1)
}

// armAnswers answers the ARM requests by the end of their path.
type armAnswers struct {
	status   int
	bodies   map[string]string
	requests []*http.Request
}

func (a *armAnswers) Do(req *http.Request) (*http.Response, error) {
	a.requests = append(a.requests, req)
	answer := &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: http.NoBody, Request: req}
	for end, body := range a.bodies {
		if strings.HasSuffix(req.URL.Path, end) {
			answer.StatusCode, answer.Body = a.status, io.NopCloser(strings.NewReader(body))
		}
	}
	return answer, nil
}

func newAnsweredClients(t *testing.T, answers *armAnswers) *armClients {
	t.Helper()
	opts := &arm.ClientOptions{
		ClientOptions:         policy.ClientOptions{Transport: answers, Retry: policy.RetryOptions{MaxRetries: -1}},
		DisableRPRegistration: true,
	}
	cred := &azfake.TokenCredential{}
	images, err := newImageClients("sub-1", cred, opts)
	require.NoError(t, err)
	vms, err := armcompute.NewVirtualMachinesClient("sub-1", cred, opts)
	require.NoError(t, err)
	skus, err := armcompute.NewResourceSKUsClient("sub-1", cred, opts)
	require.NoError(t, err)
	return &armClients{resourceGroup: "rg-1", vms: vms, skus: skus, images: images}
}

func TestImageDisks(t *testing.T) {
	const provider = "/subscriptions/sub-2/resourceGroups/rg-2/providers/Microsoft.Compute/"
	marketplace := func(version string) *armcompute.ImageReference {
		return &armcompute.ImageReference{Publisher: to.Ptr("pub"), Offer: to.Ptr("off"), SKU: to.Ptr("sku"), Version: to.Ptr(version)}
	}
	answers := &armAnswers{status: http.StatusOK, bodies: map[string]string{
		"/skus/sku/versions":                   `[{"name":"1.2.3","location":"eastus"}]`,
		"/skus/sku/versions/1.2.3":             `{"name":"1.2.3","location":"eastus","properties":{"osDiskImage":{"operatingSystem":"Linux","sizeInGb":30},"dataDiskImages":[{"lun":1,"sizeInGb":20}]}}`,
		"/skus/sku/versions/0.0.1":             `{"name":"0.0.1","location":"eastus","properties":{"osDiskImage":{"operatingSystem":"Linux"}}}`,
		"/images/managed":                      `{"properties":{"storageProfile":{"osDisk":{"diskSizeGB":30},"dataDisks":[{"lun":1,"diskSizeGB":20}]}}}`,
		"/galleries/g/images/i/versions/1.0.0": `{"properties":{"storageProfile":{"osDiskImage":{"sizeInGB":30},"dataDiskImages":[{"lun":1,"sizeInGB":20}]}}}`,
	}}
	client := newAnsweredClients(t, answers)
	want := imageDisks{osGB: 30, dataGB: map[int32]int32{1: 20}}
	for name, image := range map[string]*armcompute.ImageReference{
		"marketplace version": marketplace("1.2.3"),
		"marketplace latest":  marketplace("latest"),
		"managed image":       {ID: to.Ptr(provider + "images/managed")},
		"gallery version":     {ID: to.Ptr(provider + "galleries/g/images/i/versions/1.0.0")},
	} {
		t.Run(name, func(t *testing.T) {
			disks, err := client.ImageDisks(context.Background(), "eastus", image)
			require.NoError(t, err)
			assert.Equal(t, want, disks)
		})
	}
	disks, err := client.ImageDisks(context.Background(), "eastus", marketplace("0.0.1"))
	require.NoError(t, err)
	assert.Zero(t, disks.osGB, "a size Azure leaves out is not known")
	_, err = client.ImageDisks(context.Background(), "eastus", &armcompute.ImageReference{ID: to.Ptr(provider + "galleries/g/images/i")})
	require.ErrorIs(t, err, errSizeNotReported)
}

func TestCreateVM_NeverChangesAnExistingVM(t *testing.T) {
	for status, rejected := range map[int]bool{
		http.StatusPreconditionFailed: true, http.StatusForbidden: true,
		http.StatusRequestTimeout: false, http.StatusInternalServerError: false,
	} {
		answers := &armAnswers{status: status, bodies: map[string]string{"/virtualMachines/one": "{}"}}
		_, err := newAnsweredClients(t, answers).CreateVM(context.Background(), "one", armcompute.VirtualMachine{Location: to.Ptr("eastus")})
		require.Error(t, err)
		assert.Equal(t, rejected, errors.As(err, new(*rejectedError)), "status %d", status)
		assert.Equal(t, "*", answers.requests[0].Header.Get("If-None-Match"))
	}
}
