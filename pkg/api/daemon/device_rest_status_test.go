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

package daemon

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// deviceStatusServer mounts every core route with MountRESTRoutes, as the
// daemon does, with the real device services over storage. The webservice
// device router is mounted first and so answers the routes both serve.
func deviceStatusServer(t *testing.T, storage quicbaas.Storage) *RESTServer {
	t.Helper()
	require.NoError(t, storage.Start(context.Background()))
	ds := device.NewDatastore(storage, logging.DefaultLogger())
	devices, err := device.NewService(ds)
	require.NoError(t, err)
	profiles, err := device.NewProfileService(ds)
	require.NoError(t, err)
	templates, err := device.NewTemplateService(ds)
	require.NoError(t, err)

	src := daemonRESTCoreSources(t)
	src.DeviceService, src.DeviceProfiles, src.DeviceTemplates = devices, profiles, templates
	s := daemonRouteServer(t)
	require.NoError(t, MountRESTRoutes(s, daemonRESTRoutes(src), restapi.NewScopeGuard(deviceRESTCallers, nil, nil)))
	return s
}

// A storage fault is 500 on the daemon's device routes whatever its text
// says, and a device the store does not hold is 404.
func TestDaemonREST_DeviceStorageFaultIsInternal(t *testing.T) {
	for _, text := range []string{"leader not found", "failed to get page", "invalid device ID in log entry"} {
		t.Run(text, func(t *testing.T) {
			storage := quicbaas.NewMockStorage()
			s := deviceStatusServer(t, storage)
			storage.ListError = errors.New(text)
			storage.GetError = errors.New(text)
			for _, path := range []string{"/api/v1/platform/devices", "/api/v1/platform/devices/7", "/api/v1/platform/devices/profiles", "/api/v1/platform/devices/profiles/7"} {
				rec := serveIAM(s, http.MethodGet, path, "device-reader")
				assert.Equal(t, http.StatusInternalServerError, rec.Code, "%s: %s", path, rec.Body.String())
			}
		})
	}

	t.Run("missing record", func(t *testing.T) {
		s := deviceStatusServer(t, quicbaas.NewMockStorage())
		for _, path := range []string{"/api/v1/platform/devices/7", "/api/v1/platform/devices/profiles/7"} {
			rec := serveIAM(s, http.MethodGet, path, "device-reader")
			assert.Equal(t, http.StatusNotFound, rec.Code, "%s: %s", path, rec.Body.String())
		}
	})
}
