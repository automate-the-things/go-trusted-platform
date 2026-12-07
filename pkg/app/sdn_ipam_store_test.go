//go:build !platform_p2p

package app

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// dataStoreClient is an SDK client that serves KV() and DataStore().
type dataStoreClient struct {
	kvOnlyClient
	store    quicbaassdk.QRDBKVStore
	storeErr error
}

func (c *dataStoreClient) DataStore() (quicbaassdk.QRDBKVStore, error) {
	return c.store, c.storeErr
}

func TestNewQuicBaaSIPAMBackend_KeepsPoolsInTheDataStore(t *testing.T) {
	ctx := context.Background()
	kv := &recordingKVClient{listResp: &service.ListResponse{}}
	sdk := &dataStoreClient{kvOnlyClient: kvOnlyClient{kv: kv}, store: qrdbsdk.NewMemoryKVStore()}

	alloc, err := newQuicBaaSIPAMBackend(ctx, sdk, slog.Default())
	if err != nil {
		t.Fatalf("newQuicBaaSIPAMBackend() error = %v", err)
	}
	if kv.list == nil {
		t.Fatal("the one-time migration did not read the legacy records")
	}
	pool := &ipam.Pool{ID: "pool-a", Name: "alpha", CIDR: netip.MustParsePrefix("10.70.0.0/24")}
	if err := alloc.CreatePool(ctx, pool); err != nil {
		t.Fatalf("CreatePool() error = %v", err)
	}
	got, err := alloc.GetPoolByName(ctx, "alpha")
	if err != nil || got.ID != "pool-a" {
		t.Fatalf("GetPoolByName() = (%v, %v), want pool-a", got, err)
	}
	if kv.put != nil {
		t.Fatalf("a raw KV record was written: %+v", kv.put)
	}
}

func TestNewQuicBaaSIPAMBackend_DataStoreError(t *testing.T) {
	sdk := &dataStoreClient{kvOnlyClient: kvOnlyClient{kv: &recordingKVClient{}}, storeErr: errCoverage964e}
	if _, err := newQuicBaaSIPAMBackend(context.Background(), sdk, slog.Default()); !errors.Is(err, errCoverage964e) {
		t.Fatalf("newQuicBaaSIPAMBackend() error = %v, want the DataStore error", err)
	}
}
