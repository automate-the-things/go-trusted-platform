package vpn

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vpn/vpntest"
)

// retryAtOnce is well under defaultReadBackTiming.takeover, so a read-back
// that finishes within it did not wait for the earlier run to time out.
const retryAtOnce = 10 * time.Second

// hookKV is a KV store that calls beforePut before every Put; an error from
// it is the Put's answer.
type hookKV struct {
	quicbaassdk.QRDBKVStore
	beforePut func(ctx context.Context, key string) error
}

func (h *hookKV) Put(ctx context.Context, key string, value []byte) error {
	if err := h.beforePut(ctx, key); err != nil {
		return err
	}
	return h.QRDBKVStore.Put(ctx, key, value)
}

// once runs hook before the first Put of an entityType record.
func once(entityType string, hook func(ctx context.Context) error) func(context.Context, string) error {
	var fired atomic.Bool
	return func(ctx context.Context, key string) error {
		if strings.HasPrefix(key, entityType+"/") && fired.CompareAndSwap(false, true) {
			return hook(ctx)
		}
		return nil
	}
}

// requireReadBack runs the read-back on svc and requires acme's laptop-1.
func requireReadBack(t *testing.T, ctx context.Context, svc *Service, old quicbaas.Storage) {
	t.Helper()
	require.NoError(t, svc.ReadBack(ctx, old))
	peers, err := svc.ListPeers(ctx, "acme")
	require.NoError(t, err)
	require.Len(t, peers, 1, "the old peer is copied")
	assert.Equal(t, "laptop-1", peers[0].DeviceID)
}

func requireNoMarker(t *testing.T, svc *Service) {
	t.Helper()
	done, err := svc.readBackDone(context.Background())
	require.NoError(t, err)
	require.False(t, done, "no marker is written")
}

func TestReadBack_ContextEndsBetweenTheClaimAndTheSave(t *testing.T) {
	for _, key := range []string{entityTypeReadBackRun, entityTypePeer} {
		t.Run(key, func(t *testing.T) {
			kv, _ := vpntest.NewKVStore()
			old := newOldStore(t)
			putOldPeer(t, old, "acme", "laptop-1")

			expiring, expire := context.WithCancel(context.Background())
			defer expire()
			first := newServiceOn(t, &hookKV{QRDBKVStore: kv, beforePut: once(key, func(context.Context) error {
				expire()
				return nil
			})})
			err := first.ReadBack(expiring, old)
			require.ErrorIs(t, err, context.Canceled)
			requireNoMarker(t, first)

			ctx, cancel := context.WithTimeout(context.Background(), retryAtOnce)
			defer cancel()
			requireReadBack(t, ctx, newServiceOn(t, kv), old)
		})
	}
}

func TestReadBack_TakesOverFromACrashedNode(t *testing.T) {
	for name, saved := range map[string]bool{"before its run record": false, "after its run record": true} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), retryAtOnce)
			defer cancel()
			kv, _ := vpntest.NewKVStore()
			old := newOldStore(t)
			putOldPeer(t, old, "acme", "laptop-1")

			// The crashed node claimed the read-back and did nothing more.
			if saved {
				run, err := newServiceOn(t, kv).claimReadBack(ctx, old)
				require.NoError(t, err)
				require.NotNil(t, run)
			} else {
				claimed, err := old.PutIfAbsent(ctx, readBackRunKey(1), []byte("crashed"))
				require.NoError(t, err)
				require.True(t, claimed)
			}

			next := newServiceOn(t, kv)
			next.readBackTiming.takeover = 200 * time.Millisecond
			next.readBackTiming.poll = 10 * time.Millisecond
			start := time.Now()
			requireReadBack(t, ctx, next, old)
			assert.GreaterOrEqual(t, time.Since(start), next.readBackTiming.takeover, "a run is given time to renew first")
		})
	}
}

func TestReadBack_ASecondNodeWaitsAndCopiesNothing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	kv, _ := vpntest.NewKVStore()
	old := newOldStore(t)
	putOldPeer(t, old, "acme", "laptop-1")
	timing := readBackTiming{renew: 20 * time.Millisecond, lease: 500 * time.Millisecond, takeover: time.Second, poll: 10 * time.Millisecond}

	copying, resume := make(chan struct{}), make(chan struct{})
	nodeA := newServiceOn(t, &hookKV{QRDBKVStore: kv, beforePut: once(entityTypePeer, func(context.Context) error {
		close(copying)
		<-resume
		return nil
	})})
	nodeA.readBackTiming = timing
	aDone := make(chan error, 1)
	go func() { aDone <- nodeA.ReadBack(ctx, old) }()
	<-copying

	var copies atomic.Int64
	nodeB := newServiceOn(t, &hookKV{QRDBKVStore: kv, beforePut: func(_ context.Context, key string) error {
		if strings.HasPrefix(key, entityTypePeer+"/") {
			copies.Add(1)
		}
		return nil
	}})
	nodeB.readBackTiming = timing
	bDone := make(chan error, 1)
	go func() { bDone <- nodeB.ReadBack(ctx, old) }()

	// Longer than takeover: only node A's renewals keep node B waiting.
	select {
	case err := <-bDone:
		t.Fatalf("node B finished (%v) while node A was copying", err)
	case <-time.After(3 * timing.takeover / 2):
	}
	close(resume)
	require.NoError(t, <-aDone)
	require.NoError(t, nodeA.RevokePeer(ctx, "acme", "laptop-1"))
	require.NoError(t, <-bDone)
	assert.Zero(t, copies.Load(), "node B copies nothing")
	peers, err := nodeB.ListPeers(ctx, "acme")
	require.NoError(t, err)
	assert.Empty(t, peers, "the peer node A revoked stays revoked")
}

func TestReadBack_ARunTakenOverWritesNoMarker(t *testing.T) {
	// The check before the marker finds it, or the renewals do and end the copy.
	for name, wait := range map[string]bool{"before the marker": false, "during the copy": true} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), retryAtOnce)
			defer cancel()
			kv, _ := vpntest.NewKVStore()
			old := newOldStore(t)
			putOldPeer(t, old, "acme", "laptop-1")

			other := newServiceOn(t, kv)
			svc := newServiceOn(t, &hookKV{QRDBKVStore: kv, beforePut: once(entityTypePeer, func(workCtx context.Context) error {
				if err := other.runs.Save(workCtx, &readBackRecordState{ID: readBackRunID, Attempt: 7}); err != nil {
					return err
				}
				if wait {
					<-workCtx.Done()
				}
				return nil
			})})
			if wait {
				svc.readBackTiming.renew = 10 * time.Millisecond
			}
			err := svc.ReadBack(ctx, old)
			require.ErrorIs(t, err, errReadBackTaken)
			requireNoMarker(t, svc)
			current, err := loadRun(ctx, other.runs)
			require.NoError(t, err)
			assert.Equal(t, readBackRecordState{ID: readBackRunID, Attempt: 7}, current, "the other node's run is left alone")
		})
	}
}

func TestReadBack_ARunThatCannotRenewStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), retryAtOnce)
	defer cancel()
	kv, _ := vpntest.NewKVStore()
	old := newOldStore(t)
	putOldPeer(t, old, "acme", "laptop-1")
	refused := errors.New("put refused")

	var mu sync.Mutex
	copying := false
	svc := newServiceOn(t, &hookKV{QRDBKVStore: kv, beforePut: func(workCtx context.Context, key string) error {
		mu.Lock()
		if strings.HasPrefix(key, entityTypePeer+"/") {
			copying = true
		}
		refuse := copying && strings.HasPrefix(key, entityTypeReadBackRun+"/")
		mu.Unlock()
		if refuse {
			return refused
		}
		if strings.HasPrefix(key, entityTypePeer+"/") {
			<-workCtx.Done()
		}
		return nil
	}})
	svc.readBackTiming.renew = 10 * time.Millisecond
	svc.readBackTiming.lease = 200 * time.Millisecond
	err := svc.ReadBack(ctx, old)
	var unavailable *ErrStoreUnavailable
	require.True(t, errors.As(err, &unavailable), "got %v", err)
	require.NoError(t, ctx.Err(), "the run stopped itself")
	requireNoMarker(t, svc)
}

func TestReadBack_WaitingEndsWithTheContext(t *testing.T) {
	kv, _ := vpntest.NewKVStore()
	old := newOldStore(t)
	run, err := newServiceOn(t, kv).claimReadBack(context.Background(), old)
	require.NoError(t, err)
	require.NotNil(t, run)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	waiting := newServiceOn(t, kv)
	err = waiting.ReadBack(ctx, old)
	var unavailable *ErrStoreUnavailable
	require.True(t, errors.As(err, &unavailable), "got %v", err)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	requireNoMarker(t, waiting)
}
