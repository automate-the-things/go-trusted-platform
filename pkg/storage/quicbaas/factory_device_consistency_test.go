//go:build codec_json

package quicbaas

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	deviceentities "github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// levelKV answers every request with an empty record and records the
// consistency level each one asked for.
type levelKV struct {
	quicbaassdk.KVClient
	levels map[string]service.ConsistencyLevel
}

func (k *levelKV) Put(_ context.Context, req *service.PutRequest) (*service.PutResponse, error) {
	k.levels["put"] = req.Consistency
	return &service.PutResponse{}, nil
}

func (k *levelKV) Get(_ context.Context, req *service.GetRequest) (*service.GetResponse, error) {
	k.levels["get"] = req.Consistency
	return &service.GetResponse{Found: true, Data: []byte("{}")}, nil
}

func (k *levelKV) Delete(_ context.Context, req *service.DeleteRequest) (*service.DeleteResponse, error) {
	k.levels["delete"] = req.Consistency
	return &service.DeleteResponse{}, nil
}

type levelSDK struct {
	quicbaassdk.Client
	kv *levelKV
}

func (c levelSDK) KV() quicbaassdk.KVClient { return c.kv }

// The factory's raw-key device DAOs read and write at the configured
// consistency level; the factory's own storage, which the other raw-key DAOs
// use, stays linearizable.
func TestFactory_RawDeviceDAOsUseConfiguredConsistency(t *testing.T) {
	ctx := context.Background()
	for level, want := range map[ConsistencyLevel]service.ConsistencyLevel{
		ConsistencyLinearizable: service.ConsistencyLevelLinearizable,
		ConsistencyStrong:       service.ConsistencyLevelStrong,
		ConsistencyEventual:     service.ConsistencyLevelEventual,
	} {
		t.Run(level.String(), func(t *testing.T) {
			kv := &levelKV{}
			storage, err := NewSDKStorage(levelSDK{kv: kv})
			require.NoError(t, err)
			require.NoError(t, storage.Start(ctx))
			f := &Factory{
				config:  &Config{ConsistencyLevel: level},
				storage: storage,
				client:  &Client{},
				logger:  logging.DefaultLogger(),
			}
			devices, err := f.DeviceDAO()
			require.NoError(t, err)
			profiles, err := f.DeviceProfileDAO()
			require.NoError(t, err)
			templates, err := f.DeviceTemplateDAO()
			require.NoError(t, err)

			all := func(l service.ConsistencyLevel) map[string]service.ConsistencyLevel {
				return map[string]service.ConsistencyLevel{"put": l, "get": l, "delete": l}
			}

			kv.levels = map[string]service.ConsistencyLevel{}
			device := &deviceentities.Device{ID: 7, Serial: "SN-7"}
			require.NoError(t, devices.Save(ctx, device))
			_, err = devices.Get(ctx, 7)
			require.NoError(t, err)
			require.NoError(t, devices.Delete(ctx, device))
			assert.Equal(t, all(want), kv.levels, "device DAO")

			kv.levels = map[string]service.ConsistencyLevel{}
			profile := &deviceentities.DeviceProfile{ID: 8, Name: "p"}
			require.NoError(t, profiles.Save(ctx, profile))
			_, err = profiles.Get(ctx, 8)
			require.NoError(t, err)
			require.NoError(t, profiles.Delete(ctx, profile))
			assert.Equal(t, all(want), kv.levels, "device profile DAO")

			kv.levels = map[string]service.ConsistencyLevel{}
			template := &deviceentities.DeviceTemplate{ID: 9, Name: "t"}
			require.NoError(t, templates.Save(ctx, template))
			_, err = templates.Get(ctx, 9)
			require.NoError(t, err)
			require.NoError(t, templates.Delete(ctx, template))
			assert.Equal(t, all(want), kv.levels, "device template DAO")

			kv.levels = map[string]service.ConsistencyLevel{}
			require.NoError(t, f.Storage().Put(ctx, "Other", 1, nil, 0))
			_, _, err = f.Storage().Get(ctx, "Other", 1, 0)
			require.NoError(t, err)
			require.NoError(t, f.Storage().Delete(ctx, "Other", 1, 0))
			assert.Equal(t, all(service.ConsistencyLevelLinearizable), kv.levels, "factory storage")

			require.NoError(t, storage.Stop(ctx))
			_, err = devices.Get(ctx, 7)
			require.Error(t, err, "a device DAO outlived the factory's storage")
		})
	}
}
