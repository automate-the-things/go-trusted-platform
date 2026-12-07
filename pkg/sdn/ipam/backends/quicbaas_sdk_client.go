package backends

import (
	"context"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// NewQuicBaaSSDKBackend builds the IPAM backend on a go-quicbaas SDK client.
// Pools and allocations are qrdb entities in sdk.DataStore(); the SDK's raw
// KV rows are reached only through the legacy client, which MigrateLegacy
// reads to carry records written before the entity store into it. The pools
// are system-tenant: the data store is the SDK client's own, with no tenant
// field on a pool (ruling 1372 row 7).
//
// config.Store is ignored: the store is always the SDK's data store.
func NewQuicBaaSSDKBackend(sdk quicbaassdk.Client, config *QuicBaaSBackendConfig) (*QuicBaaSBackend, error) {
	if sdk == nil {
		return nil, ipam.ErrBackendUnavailable
	}
	store, err := sdk.DataStore()
	if err != nil {
		return nil, err
	}
	cfg := QuicBaaSBackendConfig{}
	if config != nil {
		cfg = *config
	}
	cfg.Store = store
	return NewQuicBaaSBackend(&sdkLegacyClient{sdk: sdk}, &cfg)
}

// sdkLegacyClient serves the raw QuicBaaSClient rows through the SDK's KV
// client. With an entity store the backend uses it only for the one-time
// legacy migration.
type sdkLegacyClient struct {
	sdk quicbaassdk.Client
}

// IsStarted reports whether an SDK client is set.
func (c *sdkLegacyClient) IsStarted() bool {
	return c.sdk != nil
}

// Put stores a raw row.
func (c *sdkLegacyClient) Put(ctx context.Context, entityType string, id uint64, data []byte) error {
	_, err := c.sdk.KV().Put(ctx, &service.PutRequest{EntityType: entityType, ID: id, Data: data})
	return err
}

// Get reads a raw row. A KV Get answers a miss with a typed not-found error,
// never Found=false; the backend expects found=false for a miss.
func (c *sdkLegacyClient) Get(ctx context.Context, entityType string, id uint64) ([]byte, bool, error) {
	resp, err := c.sdk.KV().Get(ctx, &service.GetRequest{EntityType: entityType, ID: id})
	if err != nil {
		if quicbaas.IsNotFound(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if resp == nil || len(resp.Data) == 0 {
		return nil, false, nil
	}
	return resp.Data, true, nil
}

// Delete removes a raw row.
func (c *sdkLegacyClient) Delete(ctx context.Context, entityType string, id uint64) error {
	_, err := c.sdk.KV().Delete(ctx, &service.DeleteRequest{EntityType: entityType, ID: id})
	return err
}

// List pages through the raw rows of one entity type.
func (c *sdkLegacyClient) List(ctx context.Context, entityType string, pageSize uint64, pageToken string) ([]*service.Entity, string, error) {
	resp, err := c.sdk.KV().List(ctx, &service.ListRequest{EntityType: entityType, PageSize: pageSize, PageToken: pageToken})
	if err != nil {
		return nil, "", err
	}
	return resp.Entities, resp.NextPageToken, nil
}

// Query has no SDK route: the entity store answers every index lookup.
func (c *sdkLegacyClient) Query(context.Context, string, string, []byte) ([]*service.Entity, error) {
	return nil, nil
}
