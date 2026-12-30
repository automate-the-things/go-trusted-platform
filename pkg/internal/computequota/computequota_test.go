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

package computequota

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

const (
	testTenant   = "tenant-a"
	testPlatform = "platform"
)

var (
	errDown    = errors.New("no answer")
	errMissing = errors.New("no such VM")
)

// records is a quota store that outlives the guards over it.
type records struct {
	quota.QuotaStore
	mu     sync.Mutex
	down   error
	lost   error             // answers a change that was written
	onRead func()            // called once, after the next GetRecord
	kept   map[string][]byte // encoded, so that no caller shares memory with it
}

func newRecords(t *testing.T) *records {
	t.Helper()
	s := &records{kept: map[string][]byte{}}
	for _, tenant := range []string{testTenant, testPlatform} {
		limits := &quota.TenantQuotas{TenantID: tenant}
		for _, resource := range []quota.ResourceType{quota.ResourceVMs, quota.ResourceVCPUs, quota.ResourceMemory, quota.ResourceDisk} {
			limits.SetLimit(resource, 100)
		}
		s.keep(t, &quota.Record{TenantID: tenant, Limits: limits})
	}
	return s
}

func (s *records) keep(t *testing.T, record *quota.Record) {
	t.Helper()
	encoded, err := json.Marshal(record)
	require.NoError(t, err)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kept[record.TenantID] = encoded
}

func (s *records) setDown(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = err
}

func (s *records) GetRecord(_ context.Context, tenantID string) (*quota.Record, error) {
	s.mu.Lock()
	record, err := s.read(tenantID)
	after := s.onRead
	s.onRead = nil
	s.mu.Unlock()
	if after != nil {
		after()
	}
	return record, err
}

func (s *records) read(tenantID string) (*quota.Record, error) {
	if s.down != nil {
		return nil, s.down
	}
	record := &quota.Record{}
	return record, json.Unmarshal(s.kept[tenantID], record)
}

func (s *records) UpdateRecord(ctx context.Context, tenantID string, change func(*quota.Record) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, err := s.read(tenantID)
	if err := errors.Join(ctx.Err(), err); err != nil {
		return err
	}
	if err := change(record); err != nil {
		return err
	}
	s.kept[tenantID], err = json.Marshal(record)
	return errors.Join(err, s.lost)
}

// expire makes every reservation of the tenant end ago before now.
func (s *records) expire(t *testing.T, ago time.Duration) {
	t.Helper()
	record, err := s.GetRecord(context.Background(), testTenant)
	require.NoError(t, err)
	for _, r := range record.Reservations {
		r.ExpiresAt = time.Now().Add(-ago)
	}
	s.keep(t, record)
}

// requireUse fails unless the tenant has VMs and disk (GB) in use, and its
// allocations take that and heldGB of disk that is only reserved.
func (s *records) requireUse(t *testing.T, vms, diskGB, heldGB int64) {
	t.Helper()
	record, err := s.GetRecord(context.Background(), testTenant)
	require.NoError(t, err)
	var used [2]int64
	if record.Usage != nil {
		used = [2]int64{record.Usage.GetUsage(quota.ResourceVMs), record.Usage.GetUsage(quota.ResourceDisk)}
	}
	var allocated [2]int64
	var held int64
	for _, r := range record.Reservations {
		switch {
		case r.Resource == quota.ResourceVMs && r.Committed:
			allocated[0] += r.Amount
		case r.Resource == quota.ResourceDisk && r.Committed:
			allocated[1] += r.Amount
		case r.Resource == quota.ResourceDisk:
			held += r.Amount
		}
	}
	require.Equal(t, [2]int64{vms, diskGB}, used, "VMs and disk in use")
	require.Equal(t, used, allocated, "VMs and disk of allocations")
	require.Equal(t, heldGB, held, "reserved disk")
}

// provider keeps VMs by name and, like Azure, removes by name only.
type provider struct {
	mu      sync.Mutex
	vms     map[string]Observed
	disks   map[string]int
	diskErr error
	moving  bool     // a disk may still change
	removed []string // the generations
	looked  func()   // called once, after the next look of a delete
	during  func()   // called once, while the next removal runs
}

func newProvider() *provider {
	return &provider{vms: map[string]Observed{}, disks: map[string]int{}}
}

func (p *provider) set(id, ref, generation string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.vms[id] = Observed{Ref: ref, Generation: generation}
}

func (p *provider) drop(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.vms, id)
}

func (p *provider) exists(_ context.Context, id, ref string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	vm, ok := p.vms[id]
	return ok && vm.Ref == ref, nil
}

func (p *provider) diskGB(_ context.Context, path string) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.disks[path], p.diskErr
}

// once takes a hook out, so that it runs one time.
func (p *provider) once(hook *func()) func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	run := *hook
	*hook = nil
	if run == nil {
		return func() {}
	}
	return run
}

func (p *provider) delete(ctx context.Context, g *Guard, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return g.Delete(ctx, KindVM, id,
		func(ctx context.Context) (Observed, error) {
			p.mu.Lock()
			vm, ok := p.vms[id]
			p.mu.Unlock()
			p.once(&p.looked)()
			if !ok {
				return Observed{}, errMissing
			}
			return vm, ctx.Err()
		},
		func(err error) bool { return errors.Is(err, errMissing) },
		func(ctx context.Context, _ string) (bool, error) {
			p.once(&p.during)()
			p.mu.Lock()
			defer p.mu.Unlock()
			p.removed = append(p.removed, p.vms[id].Generation)
			delete(p.vms, id)
			return true, ctx.Err()
		})
}

func (s *records) guard(t *testing.T, resources Resources) *Guard {
	t.Helper()
	logger := logging.DefaultLogger()
	enforcer, err := quota.NewEnforcer(s, logger.Slog())
	require.NoError(t, err)
	g := New(Quotas{Enforcer: enforcer, Records: s}, CallerTenant(testPlatform), logger)
	g.Bind(resources)
	return g
}

func scopeNamed(name string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return name, nil }
}

// cloudGuard is a guard over an inventory every node can look at.
func cloudGuard(t *testing.T, s *records, p *provider) *Guard {
	t.Helper()
	return s.guard(t, Resources{Scope: scopeNamed("cloud"), Exists: p.exists, DiskGB: p.diskGB})
}

// nodeGuard is the guard of a node whose resources only it can look at.
func nodeGuard(t *testing.T, s *records, p *provider, node string) *Guard {
	t.Helper()
	return s.guard(t, Resources{
		Scope: scopeNamed(node), Local: true, Exists: p.exists, DiskGB: p.diskGB,
		DiskAtRest: func(context.Context, string, string) bool { return !p.moving },
	})
}

func asTenant() context.Context { return WithCaller(context.Background(), testTenant) }

// create makes a VM with 10 GB of disk.
func create(t *testing.T, g *Guard, p *provider, id, generation string) *Hold {
	t.Helper()
	hold, err := g.Reserve(asTenant(), KindVM, id, 1, 1, 10)
	require.NoError(t, err)
	p.set(id, hold.Ref(), generation)
	require.NoError(t, hold.Commit(asTenant()))
	return hold
}

// requireNoLease fails when a delete still holds a name.
func requireNoLease(t *testing.T, s *records) {
	t.Helper()
	platform, err := s.GetRecord(context.Background(), testPlatform)
	require.NoError(t, err)
	require.Empty(t, platform.Reservations)
}

// A delete that was held up between its look and its removal does not remove
// the VM that has the name by then.
func TestDelete_LeavesALaterVMOfTheName(t *testing.T) {
	for name, counted := range map[string]bool{"counted VM": true, "VM without a reference": false} {
		t.Run(name, func(t *testing.T) {
			store, cloud := newRecords(t), newProvider()
			slow, other := cloudGuard(t, store, cloud), cloudGuard(t, store, cloud)
			if counted {
				create(t, other, cloud, "one", "first")
			} else {
				cloud.set("one", "", "first")
			}
			cloud.looked = func() {
				assert.NoError(t, cloud.delete(asTenant(), other, "one"))
				create(t, other, cloud, "one", "second")
			}
			require.NoError(t, cloud.delete(asTenant(), slow, "one"))

			assert.Equal(t, []string{"first"}, cloud.removed)
			assert.Equal(t, "second", cloud.vms["one"].Generation)
			store.requireUse(t, 1, 10, 0)
			requireNoLease(t, store)
		})
	}
}

// While one delete removes, no other one sends a removal.
func TestDelete_OneAtATime(t *testing.T) {
	for name, counted := range map[string]bool{"counted VM": true, "VM without a reference": false} {
		t.Run(name, func(t *testing.T) {
			store, cloud := newRecords(t), newProvider()
			first, second := cloudGuard(t, store, cloud), cloudGuard(t, store, cloud)
			if counted {
				create(t, first, cloud, "one", "first")
			} else {
				cloud.set("one", "", "first")
			}
			cloud.during = func() {
				ctx, cancel := context.WithTimeout(asTenant(), 50*time.Millisecond)
				defer cancel()
				assert.ErrorAs(t, cloud.delete(ctx, second, "one"), new(ErrDeleteRunning))
				assert.Empty(t, cloud.removed)
			}
			require.NoError(t, cloud.delete(asTenant(), first, "one"))
			assert.Equal(t, []string{"first"}, cloud.removed)
			store.requireUse(t, 0, 0, 0)
			requireNoLease(t, store)
		})
	}
}

func TestDelete_StoreDownRemovesNothing(t *testing.T) {
	for name, counted := range map[string]bool{"counted VM": true, "VM without a reference": false} {
		t.Run(name, func(t *testing.T) {
			store, cloud := newRecords(t), newProvider()
			g := cloudGuard(t, store, cloud)
			if counted {
				create(t, g, cloud, "one", "first")
			} else {
				cloud.set("one", "", "first")
			}
			store.setDown(errDown)
			require.ErrorIs(t, cloud.delete(asTenant(), g, "one"), errDown)
			assert.Empty(t, cloud.removed)
		})
	}
}

// A tag that changes while the VM is deleted does not make it another VM.
func TestDelete_ChangedReferenceIsTheSameVM(t *testing.T) {
	store, cloud := newRecords(t), newProvider()
	g := cloudGuard(t, store, cloud)
	create(t, g, cloud, "one", "first")
	cloud.looked = func() { cloud.set("one", "", "first") }
	require.NoError(t, cloud.delete(asTenant(), g, "one"))
	assert.Equal(t, []string{"first"}, cloud.removed)
	store.requireUse(t, 0, 0, 0)
}

// EC2 shows a terminated instance for a while. Each repeated delete of one ends
// its lease of the name.
func TestDelete_RepeatedWhileStillShown(t *testing.T) {
	store, cloud := newRecords(t), newProvider()
	g := cloudGuard(t, store, cloud)
	hold := create(t, g, cloud, "one", "first")
	for range 3 {
		require.NoError(t, cloud.delete(asTenant(), g, "one"))
		store.requireUse(t, 0, 0, 0)
		requireNoLease(t, store)
		cloud.set("one", hold.Ref(), "first")
	}
}

// The store fails after the removal and the daemon does not come back: another
// one that can see that the resource is gone returns the amounts. One that
// cannot look keeps them, because the resource may still be there.
func TestDelete_AnotherNodeReturnsTheAmounts(t *testing.T) {
	t.Run("of a cloud", func(t *testing.T) {
		store, cloud := newRecords(t), newProvider()
		create(t, cloudGuard(t, store, cloud), cloud, "one", "first")
		cloud.during = func() { store.setDown(errDown) }
		require.NoError(t, cloud.delete(asTenant(), cloudGuard(t, store, cloud), "one"))
		store.setDown(nil)
		store.requireUse(t, 1, 10, 0)

		other := cloudGuard(t, store, cloud)
		assert.False(t, other.reconcile(asTenant(), testTenant), "the delete may still run")
		store.expire(t, time.Second)
		assert.True(t, other.reconcile(asTenant(), testTenant))
		store.requireUse(t, 0, 0, 0)
	})
	t.Run("of a node", func(t *testing.T) {
		store, disk := newRecords(t), newProvider()
		hold := create(t, nodeGuard(t, store, disk, "node-a"), disk, "one", "first")
		other := nodeGuard(t, store, newProvider(), "node-b")
		store.expire(t, 2*foreignGrace)
		assert.False(t, other.reconcile(asTenant(), testTenant), "a VM of another node stays counted")

		_, err := hold.StartDelete(asTenant())
		require.NoError(t, err)
		store.expire(t, foreignGrace/2)
		assert.False(t, other.reconcile(asTenant(), testTenant), "its own node has time to finish")
		store.expire(t, 2*foreignGrace)
		assert.False(t, other.reconcile(asTenant(), testTenant), "the VM is still there")
		store.requireUse(t, 1, 10, 0)

		restarted := nodeGuard(t, store, disk, "node-a")
		assert.False(t, restarted.reconcile(asTenant(), testTenant), "its own node sees the VM")
		disk.drop("one")
		assert.True(t, restarted.reconcile(asTenant(), testTenant))
		store.requireUse(t, 0, 0, 0)
	})
}

// An unfinished local create is cleaned up before its amounts are returned.
func TestReconcile_DiscardsAnUnfinishedCreate(t *testing.T) {
	store := newRecords(t)
	resources := Resources{Scope: scopeNamed("node-a"), Local: true, Exists: newProvider().exists}
	hold, err := store.guard(t, resources).Reserve(asTenant(), KindVM, "one", 1, 1, 10)
	require.NoError(t, err)
	store.expire(t, time.Second)

	var discarded []string
	discardErr := errDown
	resources.Discard = func(_ context.Context, id, ref string) error {
		discarded = append(discarded, id, ref)
		return discardErr
	}
	restarted := store.guard(t, resources)
	assert.False(t, restarted.reconcile(asTenant(), testTenant))
	store.requireUse(t, 0, 0, 10)

	discardErr = nil
	assert.True(t, restarted.reconcile(asTenant(), testTenant))
	store.requireUse(t, 0, 0, 0)
	assert.Equal(t, []string{"one", hold.Ref(), "one", hold.Ref()}, discarded)
}

// A create's requests end before its reservations do.
func TestSending_EndsBeforeTheReservations(t *testing.T) {
	store := newRecords(t)
	hold, err := cloudGuard(t, store, newProvider()).Reserve(asTenant(), KindVM, "one", 1, 1, 10)
	require.NoError(t, err)
	record, err := store.GetRecord(context.Background(), testTenant)
	require.NoError(t, err)
	sending, cancel := hold.Sending(asTenant())
	defer cancel()
	until, bounded := sending.Deadline()
	require.True(t, bounded)
	for _, r := range record.Reservations {
		assert.False(t, until.After(r.ExpiresAt.Add(-leaseMargin)))
	}
}

// A create the provider works on for longer than a reservation stands stays
// charged, although no lookup shows its resource yet and the store misses some
// of the extensions.
func TestAccepted_TheReservationsStand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, p := newRecords(t), newProvider()
		hold, err := cloudGuard(t, store, p).Reserve(asTenant(), KindVM, "one", 1, 1, 10)
		require.NoError(t, err)
		elsewhere := cloudGuard(t, store, p)

		_, err = Accepted(asTenant(), hold, func(ctx context.Context) (struct{}, error) {
			_, bounded := ctx.Deadline()
			assert.False(t, bounded, "only the request is bounded")
			for minute := range 20 {
				time.Sleep(time.Minute)
				store.setDown(nil)
				elsewhere.reconcile(asTenant(), testTenant)
				store.requireUse(t, 0, 0, 10)
				store.setDown(map[bool]error{true: errDown}[minute%4 == 2])
			}
			return struct{}{}, nil
		})
		require.NoError(t, err)
		store.setDown(nil)
		p.set("one", hold.Ref(), "")
		require.NoError(t, hold.Commit(asTenant()))
		store.requireUse(t, 1, 10, 0)
	})
}

// The wait's error is the caller's, and nothing extends the reservations after
// it.
func TestAccepted_EndsWithTheOperation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, p := newRecords(t), newProvider()
		hold, err := cloudGuard(t, store, p).Reserve(asTenant(), KindVM, "one", 1, 1, 10)
		require.NoError(t, err)
		_, err = Accepted(asTenant(), hold, func(context.Context) (struct{}, error) { return struct{}{}, errDown })
		require.ErrorIs(t, err, errDown)
		time.Sleep(6 * time.Minute)
		cloudGuard(t, store, p).reconcile(asTenant(), testTenant)
		store.requireUse(t, 0, 0, 0)
	})
}

const testDisk = "/vm/one/disk.qcow2"

// grow reserves 5 GB more for the 10 GB disk of a VM.
func grow(t *testing.T) (*records, *provider, *Guard, *Growth) {
	t.Helper()
	store, disk := newRecords(t), newProvider()
	g := nodeGuard(t, store, disk, "node-a")
	hold := create(t, g, disk, "one", "first")
	disk.disks[testDisk] = 10
	growth, err := hold.Grow(asTenant(), testDisk, 15, 5)
	require.NoError(t, err)
	store.requireUse(t, 1, 10, 5)
	return store, disk, g, growth
}

func TestGrowth_UnknownIsDecidedByTheDisk(t *testing.T) {
	t.Run("grown", func(t *testing.T) {
		store, disk, _, growth := grow(t)
		disk.disks[testDisk] = 15
		outcome, err := growth.Settle(asTenant(), Unknown)
		require.NoError(t, err)
		assert.Equal(t, Grown, outcome)
		store.requireUse(t, 1, 15, 0)
	})
	t.Run("not grown", func(t *testing.T) {
		store, disk, g, growth := grow(t)
		outcome, err := growth.Settle(asTenant(), Unknown)
		require.NoError(t, err)
		assert.Equal(t, Unknown, outcome, "it may still grow")
		store.requireUse(t, 1, 10, 5)

		store.expire(t, time.Second)
		outcome, err = growth.Settle(asTenant(), Unknown)
		require.NoError(t, err)
		assert.Equal(t, Unknown, outcome, "time does not end a resize")
		disk.moving = true
		assert.False(t, g.reconcile(asTenant(), testTenant))
		store.requireUse(t, 1, 10, 5)

		disk.moving = false
		assert.True(t, g.reconcile(asTenant(), testTenant))
		store.requireUse(t, 1, 10, 0)
	})
	t.Run("disk not readable", func(t *testing.T) {
		store, disk, _, growth := grow(t)
		disk.diskErr = errDown
		store.expire(t, time.Second)
		outcome, err := growth.Settle(asTenant(), Unknown)
		require.ErrorIs(t, err, errDown)
		assert.Equal(t, Unknown, outcome)
		store.requireUse(t, 1, 10, 5)
	})
}

// A resize that failed while the store was down is not charged later.
func TestGrowth_FailedWithTheStoreDown(t *testing.T) {
	for name, sizeGB := range map[string]int{"failed": 10, "succeeded": 15} {
		t.Run(name, func(t *testing.T) {
			store, disk, g, growth := grow(t)
			disk.disks[testDisk] = sizeGB
			outcome := NotGrown
			if sizeGB == 15 {
				outcome = Grown
			}
			store.setDown(errDown)
			_, err := growth.Settle(asTenant(), outcome)
			require.ErrorIs(t, err, errDown)
			store.setDown(nil)
			store.expire(t, time.Second)
			assert.True(t, g.reconcile(asTenant(), testTenant))
			store.requireUse(t, 1, int64(sizeGB), 0)
		})
	}
}

// A VM is taken over only with an allocation its own node is migrating, that
// covers it and that the caller may bring.
func TestReceive_Refusals(t *testing.T) {
	type request struct {
		ctx    context.Context
		vmID   string
		diskGB int
		noRef  bool
	}
	for name, tc := range map[string]struct {
		moving string
		ask    request
	}{
		"no reference":      {"one", request{asTenant(), "one", 10, true}},
		"not migrating":     {"", request{asTenant(), "one", 10, false}},
		"another VM's":      {"two", request{asTenant(), "one", 10, false}},
		"smaller":           {"one", request{asTenant(), "one", 11, false}},
		"another tenant":    {"one", request{WithCaller(context.Background(), "tenant-b"), "one", 10, false}},
		"nobody identified": {"one", request{context.Background(), "one", 10, false}},
	} {
		t.Run(name, func(t *testing.T) {
			store, disk := newRecords(t), newProvider()
			hold := create(t, nodeGuard(t, store, disk, "node-a"), disk, "one", "first")
			if tc.moving != "" {
				_, err := hold.StartMove(asTenant(), tc.moving)
				require.NoError(t, err)
			}
			ref := hold.Ref()
			if tc.ask.noRef {
				ref = ""
			}
			_, err := nodeGuard(t, store, newProvider(), "node-b").Receive(tc.ask.ctx, tc.ask.vmID, ref, 1, 1, tc.ask.diskGB)
			require.ErrorAs(t, err, new(ErrNotTransferable))
		})
	}
}

func TestReceive_OneReceiverAndOneOwner(t *testing.T) {
	store, from, to := newRecords(t), newProvider(), newProvider()
	source, target := nodeGuard(t, store, from, "node-a"), nodeGuard(t, store, to, "node-b")
	hold := create(t, source, from, "one", "first")
	end, err := hold.StartMove(asTenant(), "one")
	require.NoError(t, err)

	received, err := target.Receive(asTenant(), "one", hold.Ref(), 1, 1, 10)
	require.NoError(t, err)
	_, err = nodeGuard(t, store, newProvider(), "node-c").Receive(asTenant(), "one", hold.Ref(), 1, 1, 10)
	require.ErrorAs(t, err, new(ErrNotTransferable), "a second receiver")

	store.setDown(errDown)
	require.ErrorIs(t, received.Adopt(asTenant(), "one"), errDown)
	store.setDown(nil)
	require.NoError(t, received.Adopt(asTenant(), "one"))
	to.set("one", received.Ref(), "arrived")

	// The source drops its copy, or its call failed: both change nothing.
	end()
	hold.GiveBack(asTenant())
	from.drop("one")
	store.requireUse(t, 1, 10, 0)
	store.expire(t, time.Second)
	assert.False(t, target.reconcile(asTenant(), testTenant))

	received.GiveBack(asTenant())
	store.requireUse(t, 0, 0, 0)
}

func TestReceive_RefusedGoesHome(t *testing.T) {
	store, from := newRecords(t), newProvider()
	source := nodeGuard(t, store, from, "node-a")
	hold := create(t, source, from, "one", "first")
	_, err := hold.StartMove(asTenant(), "one")
	require.NoError(t, err)
	target := nodeGuard(t, store, newProvider(), "node-b")
	received, err := target.Receive(asTenant(), "one", hold.Ref(), 1, 1, 10)
	require.NoError(t, err)

	// The store is down when the VM is refused; the next create settles it.
	store.setDown(errDown)
	received.Refuse(asTenant())
	store.setDown(nil)
	next, err := target.Reserve(asTenant(), KindVM, "next", 1, 1, 0)
	require.NoError(t, err)
	record, err := store.GetRecord(context.Background(), testTenant)
	require.NoError(t, err)
	for _, r := range record.Reservations {
		assert.Equal(t, KindVM, r.Purpose.Kind, "no transfer is left open")
	}
	next.GiveBack(asTenant())
	store.requireUse(t, 1, 10, 0)
	hold.GiveBack(asTenant())
	store.requireUse(t, 0, 0, 0)
}

// The hand-back of a first, failed move reaches the store only after the VM has
// come with a second one: the VM's amounts stay with it.
func TestReceive_LateHandBackLeavesTheNextMove(t *testing.T) {
	store, from, to := newRecords(t), newProvider(), newProvider()
	source, target := nodeGuard(t, store, from, "node-a"), nodeGuard(t, store, to, "node-b")
	hold := create(t, source, from, "one", "first")
	end, err := hold.StartMove(asTenant(), "one")
	require.NoError(t, err)
	first, err := target.Receive(asTenant(), "one", hold.Ref(), 1, 1, 10)
	require.NoError(t, err)
	store.setDown(errDown)
	require.ErrorIs(t, first.Adopt(asTenant(), "incoming-1"), errDown)
	first.Refuse(asTenant())
	store.setDown(nil)
	end()

	_, err = hold.StartMove(asTenant(), "one")
	require.NoError(t, err)
	second, err := target.Receive(asTenant(), "one", hold.Ref(), 1, 1, 10)
	require.NoError(t, err)
	require.NoError(t, second.Adopt(asTenant(), "incoming-2"))
	to.set("incoming-2", second.Ref(), "arrived")

	next, err := target.Reserve(asTenant(), KindVM, "next", 1, 1, 0)
	require.NoError(t, err)
	next.GiveBack(asTenant())
	hold.GiveBack(asTenant())
	store.requireUse(t, 1, 10, 0)
	second.GiveBack(asTenant())
	store.requireUse(t, 0, 0, 0)
}

// The store moved the allocation, but its answer was lost: the refused VM's
// amounts go back to the source all the same.
func TestReceive_AdoptAnswerLostGoesHome(t *testing.T) {
	store, from := newRecords(t), newProvider()
	hold := create(t, nodeGuard(t, store, from, "node-a"), from, "one", "first")
	_, err := hold.StartMove(asTenant(), "one")
	require.NoError(t, err)
	received, err := nodeGuard(t, store, newProvider(), "node-b").Receive(asTenant(), "one", hold.Ref(), 1, 1, 10)
	require.NoError(t, err)
	store.lost = errDown
	require.ErrorIs(t, received.Adopt(asTenant(), "incoming-1"), errDown)
	store.lost = nil
	received.Refuse(asTenant())

	store.requireUse(t, 1, 10, 0)
	hold.GiveBack(asTenant())
	store.requireUse(t, 0, 0, 0)
}

type owner struct {
	slot  Slot
	guard *Guard
}

func TestInstall_ReachesRegisteredOwnersOnly(t *testing.T) {
	registered, other := &owner{}, &owner{}
	Register(registered, &registered.slot, func(g *Guard) { registered.guard = g })
	guard := &Guard{}
	assert.True(t, Install(registered, guard))
	assert.Same(t, guard, registered.guard)
	assert.False(t, Install(other, guard))
	assert.Nil(t, other.guard)
	assert.False(t, Install(nil, guard))
	assert.False(t, Install((*owner)(nil), guard))
	assert.False(t, Install(owner{}, guard))
}
