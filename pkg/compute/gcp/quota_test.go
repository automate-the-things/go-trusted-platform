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
	"net/http"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	computepb "cloud.google.com/go/compute/apiv1/computepb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/googleapi"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/internal/quotatest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// vmDiskGB is the boot disk of the test's image.
const vmDiskGB = 10

// quotaCloud is a cloud that keeps its VMs.
type quotaCloud struct {
	*fakeGCE
	mu         sync.Mutex
	vms        map[string]*computepb.Instance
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

func newQuotaCloud() *quotaCloud {
	c := &quotaCloud{fakeGCE: &fakeGCE{}, vms: map[string]*computepb.Instance{}}
	c.getMachineType = func(context.Context, string) (*computepb.MachineType, error) {
		return &computepb.MachineType{GuestCpus: ptr(int32(2)), MemoryMb: ptr(int32(8192))}, nil
	}
	c.getImage = func(context.Context, string, string, string) (*computepb.Image, error) {
		return &computepb.Image{DiskSizeGb: ptr(int64(vmDiskGB))}, nil
	}
	c.insertInstance = func(_ context.Context, in *computepb.Instance) (*computepb.Instance, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.creates++
		if c.createErr != nil {
			return nil, c.createErr
		}
		created := runningInstance(in.GetName())
		created.Id = ptr(uint64(c.creates))
		created.Description = in.Description
		created.Disks = in.Disks
		c.vms[in.GetName()] = created
		if c.created != nil {
			c.created()
		}
		if c.lostAnswer != nil {
			return nil, c.lostAnswer
		}
		return created, nil
	}
	c.getInstance = func(ctx context.Context, name string) (*computepb.Instance, error) {
		defer c.awaitReaders()
		c.mu.Lock()
		defer c.mu.Unlock()
		if err := errors.Join(ctx.Err(), c.getErr); err != nil {
			return nil, err
		}
		if found := c.vms[name]; found != nil {
			return found, nil
		}
		return nil, &googleapi.Error{Code: http.StatusNotFound}
	}
	c.deleteInstance = func(_ context.Context, id string) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.deleteErr != nil {
			return c.deleteErr
		}
		for name, vm := range c.vms {
			if id == name || id == strconv.FormatUint(vm.GetId(), 10) {
				delete(c.vms, name)
				return nil
			}
		}
		return &googleapi.Error{Code: http.StatusNotFound}
	}
	return c
}

var unknownSizes = map[string]func(c *quotaCloud){
	"machine type without a size": func(c *quotaCloud) { c.getMachineType = nil },
	"machine type unanswered": func(c *quotaCloud) {
		c.getMachineType = func(context.Context, string) (*computepb.MachineType, error) { return nil, errUnreachable }
	},
	"image without a size": func(c *quotaCloud) { c.getImage = nil },
	"image unanswered": func(c *quotaCloud) {
		c.getImage = func(context.Context, string, string, string) (*computepb.Image, error) { return nil, errUnreachable }
	},
}

var errUnreachable = errors.New("no answer")

func profileOf(name string) *entities.DeviceProfile { return &entities.DeviceProfile{Name: name} }

func newQuotaOrchestrator(t *testing.T, cloud *quotaCloud, maxVMs int64) (*GCPOrchestrator, *quotatest.Store) {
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
func restart(t *testing.T, cloud *quotaCloud, store *quotatest.Store) *GCPOrchestrator {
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
	deleters := []*GCPOrchestrator{o, o, restart(t, cloud, store), restart(t, cloud, store)}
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

func TestCreate_DiskIsTheReservedOne(t *testing.T) {
	cloud := newQuotaCloud()
	o, _ := newQuotaOrchestrator(t, cloud, 1)
	_, err := o.Create(context.Background(), profileOf("one"))
	require.NoError(t, err)
	assert.EqualValues(t, vmDiskGB, cloud.vms["one"].GetDisks()[0].GetInitializeParams().GetDiskSizeGb())
}

func TestSourceImage(t *testing.T) {
	for configured, want := range map[string][3]string{
		"projects/debian-cloud/global/images/family/debian-12":                        {"debian-cloud", "debian-12", ""},
		"https://www.googleapis.com/compute/v1/projects/p/global/images/debian-12-v1": {"p", "", "debian-12-v1"},
		"global/images/family/own":                                                    {"proj-1", "own", ""},
		"global/images/own-1":                                                         {"proj-1", "", "own-1"},
	} {
		o := newTestOrchestrator(t, &fakeGCE{})
		o.gcp.SourceImage = configured
		project, family, name := o.sourceImage()
		assert.Equal(t, want, [3]string{project, family, name}, configured)
	}
}

func TestIsRejected(t *testing.T) {
	for code, want := range map[int]bool{
		http.StatusForbidden: true, http.StatusConflict: true,
		http.StatusRequestTimeout: false, http.StatusServiceUnavailable: false,
	} {
		assert.Equal(t, want, isRejected(&googleapi.Error{Code: code}), "status %d", code)
	}
	assert.False(t, isRejected(context.DeadlineExceeded))
}

// The instance has been deleted and its name used again when a delayed delete
// goes on: the delete names the numeric ID, so the later one stays.
func TestDelete_LeavesALaterInstanceOfTheName(t *testing.T) {
	ctx := context.Background()
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 1)
	_, err := o.Create(ctx, profileOf("one"))
	require.NoError(t, err)

	remove := cloud.deleteInstance
	cloud.deleteInstance = func(ctx context.Context, id string) error {
		later := runningInstance("one")
		later.Id = ptr(uint64(99))
		cloud.vms["one"] = later
		return remove(ctx, id)
	}
	require.NoError(t, o.Delete(ctx, "one"))
	require.Contains(t, cloud.vms, "one")
	assert.EqualValues(t, 99, cloud.vms["one"].GetId())
	requireVMs(t, store, 0)
}

// An insert GCE accepted may outlast the reservation. While it is not done, the
// instance that does not exist yet keeps its quota.
func TestCreate_PendingInsertStaysTaken(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud, 1)
	cloud.createErr = errUnreachable
	_, err := o.Create(context.Background(), profileOf("one"))
	require.ErrorIs(t, err, errUnreachable)
	cloud.createErr = nil
	store.Expire(t)

	pending := true
	cloud.pendingOperation = func(_ context.Context, name string) (bool, error) { return pending && name == "one", nil }
	_, err = o.Create(context.Background(), profileOf("two"))
	require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))

	pending = false
	store.Expire(t)
	_, err = o.Create(context.Background(), profileOf("two"))
	require.NoError(t, err)
	requireVMs(t, store, 1)
}

// What GCE accepts is visible before another node may decide the quota.
func TestCreate_RequestEndsWithTheReservation(t *testing.T) {
	cloud := newQuotaCloud()
	o, _ := newQuotaOrchestrator(t, cloud, 1)
	insert, bounded := cloud.insertInstance, false
	cloud.insertInstance = func(ctx context.Context, in *computepb.Instance) (*computepb.Instance, error) {
		_, bounded = ctx.Deadline()
		return insert(ctx, in)
	}
	_, err := o.Create(context.Background(), profileOf("one"))
	require.NoError(t, err)
	assert.True(t, bounded)
}

// Only the request is bounded: a create GCE works on for longer than a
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
	require.Error(t, restarted.Delete(context.Background(), "one"))
	requireVMs(t, store, 1)

	// An instance somebody else described holds nothing.
	cloud.vms["two"].Description = ptr("build host")
	require.NoError(t, restarted.Delete(context.Background(), "two"))
	requireVMs(t, store, 1)
}
