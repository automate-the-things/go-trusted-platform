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

package quicbaas_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// faultKV fails every Get with err.
type faultKV struct {
	quicbaassdk.KVClient
	err error
}

func (f faultKV) Get(context.Context, *service.GetRequest) (*service.GetResponse, error) {
	return nil, f.err
}

type faultSDK struct {
	quicbaassdk.Client
	kv faultKV
}

func (f faultSDK) KV() quicbaassdk.KVClient { return f.kv }

// TestGet_OnlyATypedMissIsAMiss fails the SDK's KV read below each storage's
// Get, where a miss becomes found=false, and reads the answer of the REST
// profile route above it.
func TestGet_OnlyATypedMissIsAMiss(t *testing.T) {
	storages := map[string]func(*testing.T, quicbaassdk.Client) quicbaas.Storage{
		"Client": func(_ *testing.T, sdk quicbaassdk.Client) quicbaas.Storage {
			return quicbaas.NewClientOverSDK(sdk)
		},
		"SDKStorage": func(t *testing.T, sdk quicbaassdk.Client) quicbaas.Storage {
			s, err := quicbaas.NewSDKStorage(sdk)
			require.NoError(t, err)
			require.NoError(t, s.Start(context.Background()))
			return s
		},
	}
	cases := []struct {
		name string
		err  error
		miss bool
		want int
	}{
		{"untyped leader fault", errors.New("leader not found"), false, http.StatusInternalServerError},
		{"untyped not_found code", errors.New("route_not_found"), false, http.StatusInternalServerError},
		{"typed fault quoting not found", sdkerrors.NewInternal("kv.Get", "leader not found"), false, http.StatusInternalServerError},
		{"remote miss", sdkerrors.NewNotFound("kv.Get", "no such key"), true, http.StatusNotFound},
		{"embedded miss", quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "no such key"), true, http.StatusNotFound},
	}
	for name, open := range storages {
		for _, tc := range cases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				storage := open(t, faultSDK{kv: faultKV{err: tc.err}})

				_, found, err := storage.Get(context.Background(), "device_profile", 7, 0)
				assert.False(t, found)
				if tc.miss {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, tc.err)
				}

				ds := device.NewDatastore(storage, logging.DefaultLogger())
				devices, err := device.NewService(ds)
				require.NoError(t, err)
				profiles, err := device.NewProfileService(ds)
				require.NoError(t, err)
				router := mux.NewRouter()
				rest.NewDeviceHandlers(devices, profiles, slog.Default()).RegisterRoutes(router)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/platform/devices/profiles/7", nil))
				assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			})
		}
	}
}
