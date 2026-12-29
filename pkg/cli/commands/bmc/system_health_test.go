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

package bmc

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	bmcrest "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// healthBMCService answers system-info with the given health.
type healthBMCService struct {
	restBMCService
	health string
}

func (s healthBMCService) GetSystemInfo(context.Context, uint64) (*bmc.SystemInfo, error) {
	return &bmc.SystemInfo{Manufacturer: "ExampleCorp", PowerState: bmc.PowerStateOn, Health: s.health}, nil
}

// assertPrintsHealth runs system-info in both output formats and checks the
// health each one shows.
func assertPrintsHealth(t *testing.T, health string, run func(getFlags func() *cli.CommonFlags) (string, error)) {
	t.Helper()
	table, err := run(tableGetFlags())
	require.NoError(t, err)
	assert.Contains(t, table, "Health:        "+health+"\n")

	out, err := run(jsonGetFlags())
	require.NoError(t, err)
	var resp systemInfoResponse
	require.NoError(t, json.Unmarshal([]byte(out), &resp))
	assert.Equal(t, health, resp.Health)
}

func TestRunSystemInfo_PrintsHealth(t *testing.T) {
	for _, health := range []string{"critical", "unknown"} {
		t.Run(health, func(t *testing.T) {
			logger := logging.NewLogger(slog.LevelError, io.Discard)
			h, err := bmcrest.NewHandler(bmcrest.HandlerParams{
				Logger:         logger,
				BMCService:     healthBMCService{health: health},
				ResponseWriter: response.NewResponseWriter(logger, nil),
			})
			require.NoError(t, err)
			router := mux.NewRouter()
			router.HandleFunc("/api/v1/bmc/{profileID:[0-9]+}/system-info", h.GetSystemInfo).Methods(http.MethodGet)
			server := httptest.NewServer(router)
			t.Cleanup(server.Close)

			assertPrintsHealth(t, health, func(getFlags func() *cli.CommonFlags) (string, error) {
				return runBMC(t, getFlags, "system-info", "--server-url", server.URL, "--profile-id", "42")
			})
		})
	}
}

func TestRunStandaloneSystemInfo_PrintsHealth(t *testing.T) {
	for _, health := range []string{"critical", "unknown"} {
		t.Run(health, func(t *testing.T) {
			mock := bmc.NewMockClient()
			mock.System = &bmc.SystemInfo{Manufacturer: "ExampleCorp", PowerState: bmc.PowerStateOn, Health: health}
			defer withMockBMCClient(t, mock)()

			assertPrintsHealth(t, health, func(getFlags func() *cli.CommonFlags) (string, error) {
				return runBMC(t, getFlags, withArgs([]string{"system-info"}, standaloneIPMIArgs...)...)
			})
		})
	}
}
