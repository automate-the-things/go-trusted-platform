// Copyright (c) 2025 Jeremy Hahn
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

package vrf_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/vrf"
)

func TestNewAllocator_NilRefused(t *testing.T) {
	st, err := vrf.NewStore(newFakeClient())
	require.NoError(t, err)
	var cfg vrf.ErrConfig
	_, err = vrf.NewAllocator(nil, st)
	require.ErrorAs(t, err, &cfg)
	_, err = vrf.NewAllocator(testPlan(t, 4), nil)
	require.ErrorAs(t, err, &cfg)
}

func TestAllocator_EmptyTenantRefused(t *testing.T) {
	ctx := context.Background()
	c := newFakeClient()
	a := newAllocator(t, testPlan(t, 4), c)
	var empty vrf.ErrTenantID
	_, err := a.Attach(ctx, "")
	require.ErrorAs(t, err, &empty)
	_, err = a.Get(ctx, "")
	require.ErrorAs(t, err, &empty)
	require.ErrorAs(t, a.Detach(ctx, ""), &empty)
	assert.Equal(t, 0, c.count())
}

func TestAllocator_Attach_LowestFree(t *testing.T) {
	ctx := context.Background()
	p := testPlan(t, 4)
	a := newAllocator(t, p, newFakeClient())
	for i, id := range []string{"tenant-a", "tenant-b", "tenant-c"} {
		v, err := a.Attach(ctx, id)
		require.NoError(t, err)
		want := uint32(i + 1)
		assert.Equal(t, want, v.Number)
		assert.Equal(t, p.PlatformL3VNI()+want, v.L3VNI)
		assert.Equal(t, vrf.Name(want), v.Name)
		assert.Equal(t, id, v.TenantID)
	}

	require.NoError(t, a.Detach(ctx, "tenant-b"))
	d, err := a.Attach(ctx, "tenant-d")
	require.NoError(t, err)
	assert.Equal(t, uint32(2), d.Number, "the gap left by a Detach is the lowest free number")
	e, err := a.Attach(ctx, "tenant-e")
	require.NoError(t, err)
	assert.Equal(t, uint32(4), e.Number)
}

func TestAllocator_Attach_Idempotent(t *testing.T) {
	ctx := context.Background()
	c := newFakeClient()
	a := newAllocator(t, testPlan(t, 4), c)
	first, err := a.Attach(ctx, "tenant-a")
	require.NoError(t, err)
	second, err := a.Attach(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Equal(t, first, second)
	assert.Equal(t, 1, c.count(), "a second Attach writes no second record")
}

func TestAllocator_ConcurrentAttach_DistinctL3VNIs(t *testing.T) {
	ctx := context.Background()
	const tenants = 64
	a := newAllocator(t, testPlan(t, 4), newFakeClient())

	var wg sync.WaitGroup
	got := make([]vrf.VRF, tenants)
	errs := make([]error, tenants)
	for i := range tenants {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = a.Attach(ctx, fmt.Sprintf("tenant-%d", i))
		}()
	}
	wg.Wait()

	seen := make(map[uint32]string, tenants)
	for i, v := range got {
		require.NoError(t, errs[i])
		if other, dup := seen[v.L3VNI]; dup {
			t.Fatalf("tenants %s and %s share L3VNI %d", other, v.TenantID, v.L3VNI)
		}
		seen[v.L3VNI] = v.TenantID
		assert.LessOrEqual(t, v.Number, uint32(tenants))
	}
	list, err := a.List(ctx)
	require.NoError(t, err)
	assert.Len(t, list, tenants)
}

func TestAllocator_Detach_FreesNumber(t *testing.T) {
	ctx := context.Background()
	c := newFakeClient()
	a := newAllocator(t, testPlan(t, 4), c)
	v, err := a.Attach(ctx, "tenant-a")
	require.NoError(t, err)
	require.NoError(t, a.Detach(ctx, "tenant-a"))
	assert.Equal(t, 0, c.count())

	var nf vrf.ErrVRFNotFound
	_, err = a.Get(ctx, "tenant-a")
	require.ErrorAs(t, err, &nf)
	assert.Equal(t, "tenant-a", nf.TenantID)
	require.ErrorAs(t, a.Detach(ctx, "tenant-a"), &nf)

	b, err := a.Attach(ctx, "tenant-b")
	require.NoError(t, err)
	assert.Equal(t, v.Number, b.Number)
	assert.Equal(t, v.L3VNI, b.L3VNI)
}

func TestAllocator_Exhausted(t *testing.T) {
	ctx := context.Background()
	p := testPlan(t, 4)
	c := newFakeClient()
	for n := uint32(1); n <= netplan.MaxTenantVRF; n++ {
		c.putRecord(t, p, fmt.Sprintf("tenant-%d", n), n)
	}
	a := newAllocator(t, p, c)

	_, err := a.Attach(ctx, "tenant-new")
	var ex vrf.ErrVRFExhausted
	require.ErrorAs(t, err, &ex)
	assert.Equal(t, p.PlatformL3VNI(), ex.PlatformL3VNI)
	assert.Equal(t, int(netplan.MaxTenantVRF), c.count())

	held, err := a.Attach(ctx, "tenant-500")
	require.NoError(t, err, "a tenant that holds a number still gets it")
	assert.Equal(t, uint32(500), held.Number)

	require.NoError(t, a.Detach(ctx, "tenant-500"))
	v, err := a.Attach(ctx, "tenant-new")
	require.NoError(t, err)
	assert.Equal(t, uint32(500), v.Number)
}

func TestAllocator_List_PlanEnvironmentOnly(t *testing.T) {
	ctx := context.Background()
	p4, p5 := testPlan(t, 4), testPlan(t, 5)
	c := newFakeClient()
	c.putRecord(t, p5, "tenant-other-env", 1)
	c.putRecord(t, p4, "tenant-c", 3)
	c.putRecord(t, p4, "tenant-a", 1)
	a := newAllocator(t, p4, c)

	list, err := a.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, uint32(1), list[0].Number)
	assert.Equal(t, uint32(3), list[1].Number)

	_, err = a.Get(ctx, "tenant-other-env")
	var nf vrf.ErrVRFNotFound
	require.ErrorAs(t, err, &nf)
	v, err := a.Attach(ctx, "tenant-b")
	require.NoError(t, err)
	assert.Equal(t, uint32(2), v.Number)
}

// pausingClient calls betweenPages once, after the first page of the first
// List that has a second page.
type pausingClient struct {
	*fakeClient
	paused       atomic.Bool
	betweenPages func()
}

func (p *pausingClient) List(ctx context.Context, entityType string, pageSize uint64, pageToken string) ([]*service.Entity, string, error) {
	out, next, err := p.fakeClient.List(ctx, entityType, pageSize, pageToken)
	if next != "" && p.paused.CompareAndSwap(false, true) {
		p.betweenPages()
	}
	return out, next, err
}

// TestAllocator_ReadDuringDetach_KeepsOtherTenants detaches a tenant of the
// first page while a read is between its pages. The markers are offsets, so a
// record removed there would shift the first record of the second page out of
// the read.
func TestAllocator_ReadDuringDetach_KeepsOtherTenants(t *testing.T) {
	const tenants, firstOfSecondPage = 150, 101
	reads := map[string]func(context.Context, *vrf.Allocator) (uint32, error){
		"get": func(ctx context.Context, a *vrf.Allocator) (uint32, error) {
			v, err := a.Get(ctx, fmt.Sprintf("tenant-%d", firstOfSecondPage))
			return v.Number, err
		},
		"list": func(ctx context.Context, a *vrf.Allocator) (uint32, error) {
			list, err := a.List(ctx)
			for _, v := range list {
				if v.Number == firstOfSecondPage {
					return v.Number, err
				}
			}
			return 0, err
		},
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			p := testPlan(t, 4)
			c := &pausingClient{fakeClient: newFakeClient()}
			for n := uint32(1); n <= tenants; n++ {
				c.putRecord(t, p, fmt.Sprintf("tenant-%d", n), n)
			}
			st, err := vrf.NewStore(c)
			require.NoError(t, err)
			a, err := vrf.NewAllocator(p, st)
			require.NoError(t, err)

			detached := make(chan error, 1)
			c.betweenPages = func() {
				done := make(chan struct{})
				go func() {
					defer close(done)
					detached <- a.Detach(ctx, "tenant-1")
				}()
				// A Detach that waits for the read cannot finish here; one
				// that does not wait is given the time to.
				select {
				case <-done:
				case <-time.After(250 * time.Millisecond):
				}
			}

			got, err := read(ctx, a)
			require.NoError(t, err)
			assert.Equal(t, uint32(firstOfSecondPage), got)
			require.True(t, c.paused.Load(), "the read has two pages")
			require.NoError(t, <-detached)
			assert.Equal(t, tenants-1, c.count())
		})
	}
}
