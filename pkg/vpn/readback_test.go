package vpn

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vpn/vpntest"
)

// newSharedServices builds n services over one qrdb store, as n daemons
// sharing it do, and a legacy platform store holding one acme peer.
func newSharedServices(t *testing.T, n int) ([]*Service, *quicbaas.MockStorage) {
	t.Helper()
	kv, _ := vpntest.NewKVStore()
	services := make([]*Service, 0, n)
	for range n {
		svc, err := NewService(kv, logging.DefaultLogger())
		require.NoError(t, err)
		svc.readBackPoll = time.Millisecond
		services = append(services, svc)
	}
	old := quicbaas.NewMockStorage()
	require.NoError(t, old.Start(context.Background()))
	id := recordID(entityTypePeer, "acme", "laptop-1")
	old.SetData(entityTypePeer, id, []byte(`{"id":`+itoa(id)+`,"tenant_id":"acme","device_id":"laptop-1"}`))
	return services, old
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func peerDevices(t *testing.T, svc *Service, tenant string) []string {
	t.Helper()
	peers, err := svc.ListPeers(context.Background(), tenant)
	require.NoError(t, err)
	out := make([]string, 0, len(peers))
	for _, p := range peers {
		out = append(out, p.DeviceID)
	}
	return out
}

// A daemon that finds another daemon's live claim copies nothing and does not
// return (so does not serve) until the holder's marker is stored.
func TestReadBack_WaitsForTheClaimHolder(t *testing.T) {
	services, old := newSharedServices(t, 2)
	owner, waiter := services[0], services[1]
	ctx := context.Background()
	stored, err := owner.claims.SaveIfAbsent(ctx, &readBackClaim{ID: 1, ClaimedAt: time.Now()})
	require.NoError(t, err)
	require.True(t, stored)

	done := make(chan error, 1)
	go func() { done <- waiter.ReadBack(ctx, old) }()
	select {
	case err := <-done:
		t.Fatalf("ReadBack returned %v while another daemon holds the claim", err)
	case <-time.After(50 * time.Millisecond):
	}
	assert.Empty(t, peerDevices(t, owner, "acme"), "the waiter copies nothing in")

	require.NoError(t, owner.markers.Save(ctx, &storeMarker{ID: storeMarkerID, Version: storeVersionIndexed}))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("ReadBack did not return after the marker was stored")
	}
	assert.Empty(t, peerDevices(t, owner, "acme"), "the waiter never ran the read-back")
}

// Daemons starting together run the read-back once between them, and a peer
// revoked after it is never restored by a later start.
func TestReadBack_SharedStoreRunsOnceAndKeepsARevocation(t *testing.T) {
	services, old := newSharedServices(t, 5)
	late := services[4]
	services = services[:4]
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make([]error, len(services))
	for i, svc := range services {
		wg.Go(func() { errs[i] = svc.ReadBack(ctx, old) })
	}
	wg.Wait()
	for i, err := range errs {
		require.NoError(t, err, "daemon %d", i)
	}
	_, err := services[0].claims.Get(ctx, 1)
	require.NoError(t, err, "one daemon took claim epoch 1")
	_, err = services[0].claims.Get(ctx, 2)
	assert.True(t, quicbaassdk.IsDAONotFound(err), "no daemon took a second epoch: %v", err)
	assert.Equal(t, []string{"laptop-1"}, peerDevices(t, services[0], "acme"))

	require.NoError(t, services[1].RevokePeer(ctx, "acme", "laptop-1"))
	require.NoError(t, late.ReadBack(ctx, old))
	assert.Empty(t, peerDevices(t, late, "acme"), "the revoked peer stays revoked")
}

// A claim its owner stopped refreshing is taken over with the next epoch,
// and the new owner finishes the read-back.
func TestReadBack_TakesOverAStaleClaim(t *testing.T) {
	services, old := newSharedServices(t, 1)
	svc := services[0]
	ctx := context.Background()
	stored, err := svc.claims.SaveIfAbsent(ctx, &readBackClaim{ID: 1, ClaimedAt: time.Now().Add(-2 * defaultReadBackClaimStale)})
	require.NoError(t, err)
	require.True(t, stored)

	require.NoError(t, svc.ReadBack(ctx, old))
	_, err = svc.claims.Get(ctx, 2)
	require.NoError(t, err, "the stale claim was taken over with epoch 2")
	done, err := svc.readBackDone(ctx)
	require.NoError(t, err)
	assert.True(t, done)
	assert.Equal(t, []string{"laptop-1"}, peerDevices(t, svc, "acme"))
}

// An owner whose claim was taken over writes no marker.
func TestReadBack_TakenOverOwnerWritesNoMarker(t *testing.T) {
	services, old := newSharedServices(t, 1)
	svc := services[0]
	ctx := context.Background()
	for _, epoch := range []uint64{1, 2} {
		stored, err := svc.claims.SaveIfAbsent(ctx, &readBackClaim{ID: epoch, ClaimedAt: time.Now()})
		require.NoError(t, err)
		require.True(t, stored)
	}

	err := svc.runReadBack(ctx, old, 1)
	var takenOver *ErrReadBackTakenOver
	require.True(t, errors.As(err, &takenOver), "got %v", err)
	assert.Equal(t, uint64(1), takenOver.Epoch)
	assert.Contains(t, takenOver.Error(), "epoch 1")
	done, err := svc.readBackDone(ctx)
	require.NoError(t, err)
	assert.False(t, done, "no marker is written")
}

// A waiter stops at its context's end with the store unavailable.
func TestReadBack_WaitEndsWithTheContext(t *testing.T) {
	services, old := newSharedServices(t, 1)
	svc := services[0]
	stored, err := svc.claims.SaveIfAbsent(context.Background(), &readBackClaim{ID: 1, ClaimedAt: time.Now()})
	require.NoError(t, err)
	require.True(t, stored)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err = svc.ReadBack(ctx, old)
	var unavailable *ErrStoreUnavailable
	require.True(t, errors.As(err, &unavailable), "got %v", err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

// Store failures while claiming are reported, never read as "no claim".
func TestReadBack_ReportsClaimStoreFailures(t *testing.T) {
	kv, faults := vpntest.NewKVStore()
	svc, err := NewService(kv, logging.DefaultLogger())
	require.NoError(t, err)
	old := quicbaas.NewMockStorage()
	require.NoError(t, old.Start(context.Background()))
	ctx := context.Background()

	stored, err := svc.claims.SaveIfAbsent(ctx, &readBackClaim{ID: 1, ClaimedAt: time.Now().Add(-2 * defaultReadBackClaimStale)})
	require.NoError(t, err)
	require.True(t, stored)
	faults.Set(errors.New("put refused"), nil, nil, nil)
	_, _, err = svc.claimReadBack(ctx)
	var unavailable *ErrStoreUnavailable
	require.True(t, errors.As(err, &unavailable), "got %v", err)
	require.ErrorAs(t, svc.refreshClaim(ctx, 1), &unavailable)
	faults.Set(nil, errors.New("get refused"), nil, nil)
	_, _, err = svc.claimReadBack(ctx)
	require.True(t, errors.As(err, &unavailable), "got %v", err)
}
