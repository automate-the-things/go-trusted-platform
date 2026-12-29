//go:build raft

// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package quicbaas

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	"github.com/jeremyhahn/go-quicbaas/pkg/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// quotaUpdateAttempts is how often one update starts before it reports the
// conflict.
const quotaUpdateAttempts = quota.UpdateAttempts

// testQuotas returns limits for tenantID that no default equals.
func testQuotas(tenantID string) *quota.TenantQuotas {
	return &quota.TenantQuotas{
		TenantID:  tenantID,
		Compute:   quota.ComputeQuota{MaxVMs: 3, MaxContainers: 17, MaxVCPUs: 23, MaxMemoryMB: 4097},
		Network:   quota.NetworkQuota{MaxBridges: 2, MaxPorts: 29, MaxBandwidthMbps: 101},
		Storage:   quota.StorageQuota{MaxDiskGB: 31, MaxVolumes: 7, MaxSnapshots: 11},
		UpdatedAt: time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC),
	}
}

// newTestQuotaStore returns a quota store on the client's service.
func newTestQuotaStore(t *testing.T, client *Client) *QuotaStore {
	t.Helper()
	store, err := NewQuotaStore(client.Service())
	require.NoError(t, err)
	return store
}

// startQuotaServer starts an embedded server on cfg's data directory and
// returns a client of it and its stop, so a test can start it there again.
func startQuotaServer(t *testing.T, cfg *Config) (*Client, func()) {
	t.Helper()
	server, err := NewEmbeddedServer(cfg, logging.DefaultLogger())
	require.NoError(t, err)
	require.NoError(t, server.Start(context.Background()))
	client, err := NewClient(cfg, logging.DefaultLogger())
	require.NoError(t, err)
	require.NoError(t, client.StartWithService(context.Background(), server.Service()))
	var once sync.Once
	stop := func() {
		once.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			assert.NoError(t, client.Stop(ctx))
			assert.NoError(t, server.Stop(ctx))
		})
	}
	t.Cleanup(stop)
	return client, stop
}

func TestQuotaStore_ReadBackAfterRestart(t *testing.T) {
	ctx := context.Background()
	cfg := TestConfig(t)
	want := testQuotas("tenant-restart")

	client, stop := startQuotaServer(t, cfg)
	store := newTestQuotaStore(t, client)
	require.NoError(t, store.UpdateQuota(ctx, "tenant-restart", want))
	require.NoError(t, store.UpdateUsage(ctx, "tenant-restart",
		&quota.TenantUsage{TenantID: "tenant-restart", VMs: 2, Ports: 5}))
	stop()

	client, _ = startQuotaServer(t, cfg)
	store = newTestQuotaStore(t, client)
	got, err := store.GetQuota(ctx, "tenant-restart")
	require.NoError(t, err)
	assert.Equal(t, want, got, "the limits after a restart")
	usage, err := store.GetUsage(ctx, "tenant-restart")
	require.NoError(t, err)
	require.NotNil(t, usage, "the amounts in use after a restart")
	assert.Equal(t, int64(2), usage.VMs)
	assert.Equal(t, int64(5), usage.Ports)
}

func TestQuotaStore_SameOnASecondClient(t *testing.T) {
	ctx := context.Background()
	first := newTestQuotaStore(t, newSharedTestClient(t))

	secondClient, err := NewClient(sharedServer.config, logging.DefaultLogger())
	require.NoError(t, err)
	require.NoError(t, secondClient.StartWithService(ctx, sharedServer.server.Service()))
	t.Cleanup(func() { assert.NoError(t, secondClient.Stop(context.Background())) })
	second := newTestQuotaStore(t, secondClient)

	want := testQuotas("tenant-shared")
	require.NoError(t, first.UpdateQuota(ctx, "tenant-shared", want))
	got, err := second.GetQuota(ctx, "tenant-shared")
	require.NoError(t, err)
	assert.Equal(t, want, got, "the second client reads the first one's limits")

	// The second client's change is what the first reads next: neither
	// answers from a copy of its own.
	want.Compute.MaxVMs = 1
	require.NoError(t, second.UpdateQuota(ctx, "tenant-shared", want))
	got, err = first.GetQuota(ctx, "tenant-shared")
	require.NoError(t, err)
	assert.Equal(t, want, got, "the first client reads the second one's limits")

	other, err := second.GetQuota(ctx, "tenant-without-record")
	require.NoError(t, err)
	assert.Nil(t, other, "a tenant with no record has no stored limits")
}

func TestQuotaStore_SystemTenantOnly(t *testing.T) {
	const tenantID = "tenant-limited"
	client := newSharedTestClient(t)
	store := newTestQuotaStore(t, client)
	system := context.Background()
	asTenant := qbiam.ContextWithTenant(system, tenantID)
	id := guardedEntityID(tenantID)
	want := testQuotas(tenantID)

	// A request that carries the limited tenant still writes the platform's
	// record, not one in the tenant's keyspace.
	require.NoError(t, store.UpdateQuota(asTenant, tenantID, want))
	_, found, err := client.Get(system, quotaEntityType, id, 0)
	require.NoError(t, err)
	assert.True(t, found, "the record is in the system tenant's store")
	_, found, err = client.Get(asTenant, quotaEntityType, id, 0)
	require.NoError(t, err)
	assert.False(t, found, "the tenant's own store holds no record")

	// What the tenant writes at the same key in its own store changes no
	// limit, whoever asks.
	raised := testQuotas(tenantID)
	raised.Compute.MaxVMs = 1_000_000
	forged, err := (&quota.Record{TenantID: tenantID, Revision: 99, Limits: raised}).Marshal()
	require.NoError(t, err)
	require.NoError(t, client.Put(asTenant, quotaEntityType, id, forged, 0))
	t.Cleanup(func() { assert.NoError(t, client.Delete(asTenant, quotaEntityType, id, 0)) })
	for name, ctx := range map[string]context.Context{"system": system, "tenant": asTenant} {
		got, err := store.GetQuota(ctx, tenantID)
		require.NoError(t, err, name)
		assert.Equal(t, want, got, "limits read with the %s context", name)
	}
}

func TestQuotaStore_LimitsAndUsageKeepEachOther(t *testing.T) {
	ctx := context.Background()
	store := newTestQuotaStore(t, newSharedTestClient(t))
	require.NoError(t, store.UpdateUsage(ctx, "tenant-a", &quota.TenantUsage{TenantID: "tenant-a", VMs: 9}))

	// The new limit is below the present use; it is accepted and the use
	// stays as it was.
	want := testQuotas("tenant-a")
	require.NoError(t, store.UpdateQuota(ctx, "tenant-a", want))
	require.NoError(t, store.UpdateUsage(ctx, "tenant-a", &quota.TenantUsage{TenantID: "tenant-a", VMs: 8}))

	record, err := store.GetRecord(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Equal(t, want, record.Limits)
	assert.Equal(t, int64(8), record.Usage.VMs)
	assert.Equal(t, uint64(3), record.Revision)
}

func TestQuotaStore_ConcurrentUpdatesAreAllKept(t *testing.T) {
	ctx := context.Background()
	client := newSharedTestClient(t)
	const writers = 4
	errs := make(chan error, writers)
	// No writer writes before every one has read the same absent record.
	var haveRead sync.WaitGroup
	haveRead.Add(writers)
	for range writers {
		store := newTestQuotaStore(t, client)
		var first sync.Once
		go func() {
			errs <- store.UpdateRecord(ctx, "tenant-race", func(r *quota.Record) error {
				first.Do(func() { haveRead.Done(); haveRead.Wait() })
				r.MaxVolumesGB++
				return nil
			})
		}()
	}
	for range writers {
		require.NoError(t, <-errs)
	}
	record, err := newTestQuotaStore(t, client).GetRecord(ctx, "tenant-race")
	require.NoError(t, err)
	assert.Equal(t, int64(writers), record.MaxVolumesGB, "no writer replaced another's change")
}

func TestQuotaStore_UpdateRecordGivesUpAfterBoundedAttempts(t *testing.T) {
	ctx := context.Background()
	client := newSharedTestClient(t)
	store, other := newTestQuotaStore(t, client), newTestQuotaStore(t, client)

	runs := 0
	err := store.UpdateRecord(ctx, "tenant-busy", func(r *quota.Record) error {
		runs++
		r.MaxVolumesGB = -1
		return other.UpdateRecord(ctx, "tenant-busy", func(r *quota.Record) error {
			r.MaxVolumesGB = int64(runs)
			return nil
		})
	})
	var conflict quota.ErrRecordConflict
	require.ErrorAs(t, err, &conflict)
	assert.Equal(t, quota.ErrRecordConflict{TenantID: "tenant-busy", Attempts: quotaUpdateAttempts}, conflict)
	assert.Equal(t, quotaUpdateAttempts, runs)
	record, err := store.GetRecord(ctx, "tenant-busy")
	require.NoError(t, err)
	assert.Equal(t, int64(quotaUpdateAttempts), record.MaxVolumesGB, "the other writer's record stands")
}

func TestQuotaStore_RefusedChangeWritesNothing(t *testing.T) {
	ctx := context.Background()
	store := newTestQuotaStore(t, newSharedTestClient(t))
	refused := errors.New("refused")
	err := store.UpdateRecord(ctx, "tenant-refused", func(*quota.Record) error { return refused })
	assert.Equal(t, refused, err)
	_, err = store.GetRecord(ctx, "tenant-refused")
	assert.Equal(t, quota.ErrTenantNotFound{TenantID: "tenant-refused"}, err)
}

func TestQuotaStore_RefusesMissingArguments(t *testing.T) {
	_, err := NewQuotaStore(nil)
	assert.Equal(t, ErrEmbeddedServiceRequired{}, err)

	ctx := context.Background()
	store := newTestQuotaStore(t, newSharedTestClient(t))
	assert.Error(t, store.UpdateQuota(ctx, "tenant-a", nil))
	assert.Error(t, store.UpdateUsage(ctx, "tenant-a", nil))
	_, err = store.GetRecord(ctx, "")
	assert.Equal(t, quota.ErrTenantNotFound{}, err)
	assert.Equal(t, quota.ErrTenantNotFound{}, store.UpdateQuota(ctx, "", testQuotas("")))
}

// failingQuotaService fails every read, as a sealed store does.
type failingQuotaService struct {
	service.QuicBaaS
	err error
}

func (s failingQuotaService) Get(context.Context, *service.GetRequest) (*service.GetResponse, error) {
	return nil, s.err
}

func TestQuotaStore_FailedReadIsNotAMissingRecord(t *testing.T) {
	sealed := errors.New("sealed")
	store, err := NewQuotaStore(failingQuotaService{err: sealed})
	require.NoError(t, err)

	_, err = store.GetQuota(context.Background(), "tenant-a")
	require.ErrorIs(t, err, sealed)
	var failed quota.ErrStoreFailed
	assert.ErrorAs(t, err, &failed)
	// The nil transaction of failingQuotaService panics if the update goes on
	// to write over a record it could not read.
	assert.ErrorIs(t, store.UpdateQuota(context.Background(), "tenant-a", testQuotas("tenant-a")), sealed)
}
