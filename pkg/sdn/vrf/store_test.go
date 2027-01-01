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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/vrf"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// fakeClient is an in-memory vrf.Client. It honours the page size and
// marker of List and fails the operation named in failOp.
type fakeClient struct {
	mu        sync.Mutex
	data      map[string]map[uint64][]byte
	failOp    string
	listCalls int
	sorted    map[string][]uint64 // ids in order, dropped on each write
}

var errFake = errors.New("fake store down")

func newFakeClient() *fakeClient {
	return &fakeClient{data: make(map[string]map[uint64][]byte)}
}

func (f *fakeClient) Put(_ context.Context, entityType string, id uint64, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.putLocked(entityType, id, data)
}

// putLocked writes one value. The caller holds f.mu.
func (f *fakeClient) putLocked(entityType string, id uint64, data []byte) error {
	if f.failOp == "put" {
		return errFake
	}
	if f.data[entityType] == nil {
		f.data[entityType] = make(map[uint64][]byte)
	}
	f.data[entityType][id] = append([]byte(nil), data...)
	f.sorted = nil
	return nil
}

func (f *fakeClient) Create(_ context.Context, entityType string, id uint64, data []byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, taken := f.data[entityType][id]; taken && f.failOp != "put" {
		return false, nil
	}
	if err := f.putLocked(entityType, id, data); err != nil {
		return false, err
	}
	return true, nil
}

func (f *fakeClient) CompareAndDelete(_ context.Context, entityType string, id uint64, expected []byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOp == "delete" {
		return false, errFake
	}
	stored, ok := f.data[entityType][id]
	if !ok || !bytes.Equal(stored, expected) {
		return false, nil
	}
	delete(f.data[entityType], id)
	f.sorted = nil
	return true, nil
}

func (f *fakeClient) List(_ context.Context, entityType string, pageSize uint64, pageToken string) ([]*service.Entity, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	if f.failOp == "list" {
		return nil, "", errFake
	}
	ids, ok := f.sorted[entityType]
	if !ok {
		for id := range f.data[entityType] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		if f.sorted == nil {
			f.sorted = make(map[string][]uint64)
		}
		f.sorted[entityType] = ids
	}
	start := 0
	if pageToken != "" {
		n, err := strconv.Atoi(pageToken)
		if err != nil {
			return nil, "", err
		}
		start = n
	}
	end := min(start+int(pageSize), len(ids))
	out := make([]*service.Entity, 0, end-start)
	for _, id := range ids[start:end] {
		out = append(out, &service.Entity{ID: id, Data: append([]byte(nil), f.data[entityType][id]...)})
	}
	next := ""
	if end < len(ids) {
		next = strconv.Itoa(end)
	}
	return out, next, nil
}

// count returns the number of stored entities of every type.
func (f *fakeClient) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, m := range f.data {
		n += len(m)
	}
	return n
}

// putRaw writes data under the VRF entity type directly.
func (f *fakeClient) putRaw(id uint64, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.data["sdn_tenant_vrf"] == nil {
		f.data["sdn_tenant_vrf"] = make(map[uint64][]byte)
	}
	f.data["sdn_tenant_vrf"][id] = data
	f.sorted = nil
}

// putRecord writes the record of tenant number n in plan p directly.
func (f *fakeClient) putRecord(t *testing.T, p *netplan.Plan, tenantID string, n uint32) vrf.VRF {
	t.Helper()
	l3vni, err := p.TenantL3VNI(n)
	require.NoError(t, err)
	v := vrf.VRF{TenantID: tenantID, Name: vrf.Name(n), Number: n, L3VNI: l3vni}
	data, err := json.Marshal(v)
	require.NoError(t, err)
	f.putRaw(uint64(l3vni), data)
	return v
}

func testPlan(t *testing.T, e uint16) *netplan.Plan {
	t.Helper()
	p, err := netplan.New(netplan.Environment{ID: e}, zone.Defaults())
	require.NoError(t, err)
	return p
}

func newAllocator(t *testing.T, p *netplan.Plan, c *fakeClient) *vrf.Allocator {
	t.Helper()
	st, err := vrf.NewStore(c)
	require.NoError(t, err)
	a, err := vrf.NewAllocator(p, st)
	require.NoError(t, err)
	return a
}

func TestNewStore_NilClientRefused(t *testing.T) {
	_, err := vrf.NewStore(nil)
	var cfg vrf.ErrConfig
	require.ErrorAs(t, err, &cfg)
}

func TestStore_ReopenKeepsRecords(t *testing.T) {
	ctx := context.Background()
	p := testPlan(t, 4)
	c := newFakeClient()
	first := newAllocator(t, p, c)
	a, err := first.Attach(ctx, "tenant-a")
	require.NoError(t, err)
	b, err := first.Attach(ctx, "tenant-b")
	require.NoError(t, err)
	want, err := first.List(ctx)
	require.NoError(t, err)

	reopened := newAllocator(t, p, c)
	got, err := reopened.List(ctx)
	require.NoError(t, err)
	assert.Equal(t, want, got)
	again, err := reopened.Attach(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Equal(t, a, again)
	gotB, err := reopened.Get(ctx, "tenant-b")
	require.NoError(t, err)
	assert.Equal(t, b, gotB)
	next, err := reopened.Attach(ctx, "tenant-c")
	require.NoError(t, err)
	assert.Equal(t, uint32(3), next.Number)
}

func TestStore_List_FollowsPageMarker(t *testing.T) {
	ctx := context.Background()
	p := testPlan(t, 4)
	c := newFakeClient()
	for n := uint32(1); n <= 250; n++ {
		c.putRecord(t, p, fmt.Sprintf("tenant-%d", n), n)
	}
	st, err := vrf.NewStore(c)
	require.NoError(t, err)
	got, err := st.List(ctx)
	require.NoError(t, err)
	assert.Len(t, got, 250)
	assert.Equal(t, 3, c.listCalls, "250 records at 100 a page are three pages")

	a, err := vrf.NewAllocator(p, st)
	require.NoError(t, err)
	v, err := a.Attach(ctx, "tenant-new")
	require.NoError(t, err)
	assert.Equal(t, uint32(251), v.Number, "a number on a later page is not handed out again")
}

// repeatingClient answers every List with the next token of tokens, in turn,
// and no record; it fails a caller that asks more than maxCalls times.
type repeatingClient struct {
	*fakeClient
	tokens []string
	calls  int
}

func (c *repeatingClient) List(context.Context, string, uint64, string) ([]*service.Entity, string, error) {
	const maxCalls = 10
	c.calls++
	if c.calls > maxCalls {
		return nil, "", fmt.Errorf("list called more than %d times", maxCalls)
	}
	return nil, c.tokens[(c.calls-1)%len(c.tokens)], nil
}

func TestStore_List_RepeatedPageTokenIsAnError(t *testing.T) {
	for name, tokens := range map[string][]string{
		"same token each time": {"100"},
		"tokens in a circle":   {"100", "200", "300"},
	} {
		t.Run(name, func(t *testing.T) {
			c := &repeatingClient{fakeClient: newFakeClient(), tokens: tokens}
			st, err := vrf.NewStore(c)
			require.NoError(t, err)
			got, err := st.List(context.Background())
			var repeated vrf.ErrPageToken
			require.ErrorAs(t, err, &repeated)
			assert.Equal(t, "100", repeated.Token)
			assert.Contains(t, err.Error(), `"100"`)
			assert.Nil(t, got, "a partial list is not returned")
			assert.Equal(t, len(tokens)+1, c.calls)
		})
	}
}

func TestStore_CorruptRecordIsAnError(t *testing.T) {
	p := testPlan(t, 4)
	l3vni, err := p.TenantL3VNI(1)
	require.NoError(t, err)
	enc := func(v vrf.VRF) []byte {
		data, err := json.Marshal(v)
		require.NoError(t, err)
		return data
	}
	good := vrf.VRF{TenantID: "tenant-a", Name: vrf.Name(1), Number: 1, L3VNI: l3vni}
	cases := map[string]struct {
		id   uint64
		data []byte
	}{
		"does not decode":     {uint64(l3vni), []byte("{not json")},
		"id is not the L3VNI": {uint64(l3vni) + 1, enc(good)},
		"number disagrees":    {uint64(l3vni), enc(vrf.VRF{TenantID: "tenant-a", Name: vrf.Name(2), Number: 2, L3VNI: l3vni})},
		"number out of range": {uint64(l3vni), enc(vrf.VRF{TenantID: "tenant-a", Name: vrf.Name(0), Number: 0, L3VNI: l3vni})},
		"name disagrees":      {uint64(l3vni), enc(vrf.VRF{TenantID: "tenant-a", Name: "acme", Number: 1, L3VNI: l3vni})},
		"no tenant":           {uint64(l3vni), enc(vrf.VRF{Name: vrf.Name(1), Number: 1, L3VNI: l3vni})},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			c := newFakeClient()
			c.putRaw(tc.id, tc.data)
			a := newAllocator(t, p, c)

			_, err := a.Attach(ctx, "tenant-b")
			var rec vrf.ErrRecord
			require.ErrorAs(t, err, &rec)
			assert.Equal(t, tc.id, rec.ID)
			assert.Equal(t, 1, c.count(), "nothing is assigned over a corrupt record")

			_, err = a.List(ctx)
			require.ErrorAs(t, err, &rec)
			_, err = a.Get(ctx, "tenant-a")
			require.ErrorAs(t, err, &rec)
			require.ErrorAs(t, a.Detach(ctx, "tenant-a"), &rec)
		})
	}
}

// TestStore_L3VNIOutsideEveryEnvironmentIsAnError covers records whose L3VNI
// carries their number but belongs to no environment's tenant VRFs.
func TestStore_L3VNIOutsideEveryEnvironmentIsAnError(t *testing.T) {
	const l3vniBase uint32 = 10_000_000
	block := func(e uint32) uint32 { return l3vniBase + e*netplan.VNIBlock }
	cases := map[string]uint32{
		"overlay VNI":                 4*netplan.VNIBlock + 1,
		"L3VNI base":                  l3vniBase + 1,
		"below the first environment": block(uint32(netplan.MinEnvironment)-1) + 1,
		"above the last environment":  block(uint32(netplan.MaxEnvironment)+1) + 1,
	}
	for name, l3vni := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			c := newFakeClient()
			st, err := vrf.NewStore(c)
			require.NoError(t, err)
			v := vrf.VRF{TenantID: "tenant-a", Name: vrf.Name(1), Number: 1, L3VNI: l3vni}

			var rec vrf.ErrRecord
			_, err = st.Create(ctx, v)
			require.ErrorAs(t, err, &rec)
			assert.Equal(t, uint64(l3vni), rec.ID)
			assert.Equal(t, 0, c.count(), "a refused record is not stored")

			data, err := json.Marshal(v)
			require.NoError(t, err)
			c.putRaw(uint64(l3vni), data)
			a := newAllocator(t, testPlan(t, 4), c)
			_, err = a.List(ctx)
			require.ErrorAs(t, err, &rec)
			_, err = a.Attach(ctx, "tenant-b")
			require.ErrorAs(t, err, &rec)
			assert.Equal(t, 1, c.count())
		})
	}
}

// TestStore_EnvironmentBoundsAccepted covers the first and last tenant L3VNI
// of the first and last environments.
func TestStore_EnvironmentBoundsAccepted(t *testing.T) {
	ctx := context.Background()
	c := newFakeClient()
	st, err := vrf.NewStore(c)
	require.NoError(t, err)
	for _, e := range []uint16{netplan.MinEnvironment, netplan.MaxEnvironment} {
		for _, n := range []uint32{1, netplan.MaxTenantVRF} {
			l3vni, err := testPlan(t, e).TenantL3VNI(n)
			require.NoError(t, err)
			created, err := st.Create(ctx, vrf.VRF{TenantID: "tenant-a", Name: vrf.Name(n), Number: n, L3VNI: l3vni})
			require.NoError(t, err)
			assert.True(t, created)
		}
	}
	got, err := st.List(ctx)
	require.NoError(t, err)
	assert.Len(t, got, 4)
}

func TestStore_TwoRecordsOfOneTenantIsAnError(t *testing.T) {
	ctx := context.Background()
	p := testPlan(t, 4)
	c := newFakeClient()
	c.putRecord(t, p, "tenant-a", 1)
	c.putRecord(t, p, "tenant-a", 2)
	a := newAllocator(t, p, c)
	_, err := a.Attach(ctx, "tenant-a")
	var rec vrf.ErrRecord
	require.ErrorAs(t, err, &rec)
}

func TestStore_ErrorOnEachCall(t *testing.T) {
	ctx := context.Background()
	p := testPlan(t, 4)

	t.Run("list", func(t *testing.T) {
		c := newFakeClient()
		a := newAllocator(t, p, c)
		_, err := a.Attach(ctx, "tenant-a")
		require.NoError(t, err)
		c.failOp = "list"
		_, err = a.Attach(ctx, "tenant-b")
		require.ErrorIs(t, err, errFake)
		_, err = a.Get(ctx, "tenant-a")
		require.ErrorIs(t, err, errFake)
		_, err = a.List(ctx)
		require.ErrorIs(t, err, errFake)
		require.ErrorIs(t, a.Detach(ctx, "tenant-a"), errFake)
		assert.Equal(t, 1, c.count())
	})

	t.Run("put", func(t *testing.T) {
		c := newFakeClient()
		a := newAllocator(t, p, c)
		c.failOp = "put"
		v, err := a.Attach(ctx, "tenant-a")
		require.ErrorIs(t, err, errFake)
		assert.Equal(t, vrf.VRF{}, v)
		assert.Equal(t, 0, c.count(), "a failed put assigns nothing")
		c.failOp = ""
		_, err = a.Get(ctx, "tenant-a")
		var nf vrf.ErrVRFNotFound
		require.ErrorAs(t, err, &nf)
	})

	t.Run("delete", func(t *testing.T) {
		c := newFakeClient()
		a := newAllocator(t, p, c)
		v, err := a.Attach(ctx, "tenant-a")
		require.NoError(t, err)
		c.failOp = "delete"
		require.ErrorIs(t, a.Detach(ctx, "tenant-a"), errFake)
		c.failOp = ""
		got, err := a.Get(ctx, "tenant-a")
		require.NoError(t, err)
		assert.Equal(t, v, got, "a failed delete keeps the record")
	})
}
