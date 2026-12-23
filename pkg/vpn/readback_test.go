package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vpn/vpntest"
)

// newOldStore is the platform Storage the VPN records lived in before the
// indexed DAO.
func newOldStore(t *testing.T) *quicbaas.MockStorage {
	t.Helper()
	old := quicbaas.NewMockStorage()
	require.NoError(t, old.Start(context.Background()))
	return old
}

// putOld stores record in old under id, as the platform Storage did.
func putOld(t *testing.T, old *quicbaas.MockStorage, entityType string, id uint64, record any) {
	t.Helper()
	data, err := json.Marshal(record)
	require.NoError(t, err)
	old.SetData(entityType, id, data)
}

func putOldPeer(t *testing.T, old *quicbaas.MockStorage, tenant, device string) {
	t.Helper()
	id := recordID(entityTypePeer, tenant, device)
	putOld(t, old, entityTypePeer, id, Peer{ID: id, TenantID: tenant, DeviceID: device})
}

func newServiceOn(t *testing.T, kv quicbaassdk.QRDBKVStore) *Service {
	t.Helper()
	svc, err := NewService(kv, logging.DefaultLogger())
	require.NoError(t, err)
	return svc
}

func TestReadBack_NeverBringsBackAPeerDeletedSince(t *testing.T) {
	ctx := context.Background()
	kv, _ := vpntest.NewKVStore()
	old := newOldStore(t)
	putOldPeer(t, old, "acme", "laptop-1")

	nodeA := newServiceOn(t, kv)
	require.NoError(t, nodeA.ReadBack(ctx, old))
	peers, err := nodeA.ListPeers(ctx, "acme")
	require.NoError(t, err)
	require.Len(t, peers, 1, "the old peer is read back")
	require.NoError(t, nodeA.RevokePeer(ctx, "acme", "laptop-1"))

	nodeB := newServiceOn(t, kv)
	require.NoError(t, nodeB.ReadBack(ctx, old))
	peers, err = nodeB.ListPeers(ctx, "acme")
	require.NoError(t, err)
	assert.Empty(t, peers, "a revoked peer is never copied back from the old store")
}

func TestReadBack_RefusesAStoreWithoutAGuardedCreate(t *testing.T) {
	kv, _ := vpntest.NewKVStore()
	svc := newServiceOn(t, kv)
	err := svc.ReadBack(context.Background(), struct{ quicbaas.Storage }{newOldStore(t)})
	var missing *ErrMissingDependency
	require.True(t, errors.As(err, &missing), "got %v", err)
	err = svc.ReadBack(context.Background(), nil)
	require.True(t, errors.As(err, &missing), "got %v", err)
}

func TestReadBack_ReportsAFailedClaimAndWritesNoMarker(t *testing.T) {
	ctx := context.Background()
	kv, _ := vpntest.NewKVStore()
	old := newOldStore(t)
	putOldPeer(t, old, "acme", "laptop-1")
	old.PutError = errors.New("parameter store unavailable")

	svc := newServiceOn(t, kv)
	err := svc.ReadBack(ctx, old)
	var unavailable *ErrStoreUnavailable
	require.True(t, errors.As(err, &unavailable), "got %v", err)

	old.PutError = nil
	require.NoError(t, svc.ReadBack(ctx, old), "no marker was written, so the read-back runs again")
	peers, err := svc.ListPeers(ctx, "acme")
	require.NoError(t, err)
	assert.Len(t, peers, 1)
}

func TestReadBack_FailedCopyIsRetriedAtOnce(t *testing.T) {
	for _, key := range []string{entityTypeReadBackRun, entityTypePeer, entityTypeStoreMarker} {
		t.Run(key, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), retryAtOnce)
			defer cancel()
			kv, _ := vpntest.NewKVStore()
			old := newOldStore(t)
			putOldPeer(t, old, "acme", "laptop-1")
			refused := errors.New("put refused")

			failed := newServiceOn(t, &hookKV{QRDBKVStore: kv, beforePut: once(key, func(context.Context) error { return refused })})
			err := failed.ReadBack(ctx, old)
			var unavailable *ErrStoreUnavailable
			require.True(t, errors.As(err, &unavailable), "got %v", err)
			require.ErrorIs(t, err, refused)

			requireReadBack(t, ctx, newServiceOn(t, kv), old)
		})
	}
}

func TestReadBack_KeepsOldLeasesThatShareAWireGuardKey(t *testing.T) {
	ctx := context.Background()
	kv, _ := vpntest.NewKVStore()
	old := newOldStore(t)
	// The same device reconnected under a new lease ID before its old lease
	// expired, and a lease of another tenant carries the same public key.
	leases := []Lease{testLease("acme", "l-1"), testLease("acme", "l-2"), testLease("globex", "l-3")}
	for i := range leases {
		leases[i].WireGuardPublicKey = leases[0].WireGuardPublicKey
		leases[i].ID = recordID(entityTypeLease, leases[i].TenantID, leases[i].LeaseID)
		putOld(t, old, entityTypeLease, leases[i].ID, leases[i])
	}

	svc := newServiceOn(t, kv)
	require.NoError(t, svc.ReadBack(ctx, old), "leases sharing a key never stop the read-back")
	for _, l := range leases {
		got, err := svc.leases.Get(ctx, l.TenantID, l.LeaseID)
		require.NoError(t, err)
		assert.Equal(t, expiryKey(l.ExpiresAt), got.ExpiresAtKey)
	}
}
