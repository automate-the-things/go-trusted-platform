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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/baremetal"
	bmcrest "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// provisionStatusService holds the provisioning runs the REST handler reads.
type provisionStatusService struct {
	bmcrest.BaremetalServicer
	runs map[uint64]*baremetal.ProvisionResult
}

func (s provisionStatusService) Status(_ context.Context, profileID uint64) (*baremetal.ProvisionResult, error) {
	run, ok := s.runs[profileID]
	if !ok {
		return nil, baremetal.ErrProvisionNotFound{}
	}
	return run, nil
}

// newProvisionStatusServer serves the real platformd handler of the
// provisioning state. A nil service is a daemon with no provisioning backend.
func newProvisionStatusServer(t *testing.T, service bmcrest.BaremetalServicer) *httptest.Server {
	t.Helper()
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	h, err := bmcrest.NewHandler(bmcrest.HandlerParams{
		Logger:           logger,
		BMCService:       restBMCService{},
		BaremetalService: service,
		ResponseWriter:   response.NewResponseWriter(logger, nil),
	})
	require.NoError(t, err)

	router := mux.NewRouter()
	router.HandleFunc("/api/v1/bmc/{profileID:[0-9]+}/provision", h.ProvisionStatus).Methods(http.MethodGet)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server
}

func yamlGetFlags() func() *cli.CommonFlags {
	return func() *cli.CommonFlags {
		return &cli.CommonFlags{OutputFormat: cli.OutputFormatYAML}
	}
}

func TestProvisionStatus_PrintsTheServersState(t *testing.T) {
	started := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	updated := started.Add(5 * time.Minute)
	server := newProvisionStatusServer(t, provisionStatusService{runs: map[uint64]*baremetal.ProvisionResult{
		42: {
			ProvisionID: "run-1", ProfileID: 42, Status: baremetal.StatusInstalling,
			Message: "installing the system", StartedAt: started, UpdatedAt: updated,
		},
		43: {
			ProvisionID: "run-2", ProfileID: 43, Status: baremetal.StatusComplete,
			StartedAt: started, UpdatedAt: updated,
		},
	}})
	run := func(t *testing.T, getFlags func() *cli.CommonFlags, profileID string) string {
		t.Helper()
		out, err := runBMC(t, getFlags, "provision-status", "--server-url", server.URL, "--profile-id", profileID)
		require.NoError(t, err)
		return out
	}

	t.Run("table", func(t *testing.T) {
		assert.Equal(t, "Profile:      42\n"+
			"Provision ID: run-1\n"+
			"Status:       installing\n"+
			"Message:      installing the system\n"+
			"Started:      2026-12-01T10:00:00Z\n"+
			"Updated:      2026-12-01T10:05:00Z\n", run(t, tableGetFlags(), "42"))
	})
	t.Run("table without a message", func(t *testing.T) {
		assert.Equal(t, "Profile:      43\n"+
			"Provision ID: run-2\n"+
			"Status:       complete\n"+
			"Started:      2026-12-01T10:00:00Z\n"+
			"Updated:      2026-12-01T10:05:00Z\n", run(t, tableGetFlags(), "43"))
	})
	t.Run("json", func(t *testing.T) {
		assert.JSONEq(t, `{"profile_id":"42","provision_id":"run-1","status":"installing",
			"message":"installing the system",
			"started_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-01T10:05:00Z"}`,
			run(t, jsonGetFlags(), "42"))
	})
	t.Run("yaml", func(t *testing.T) {
		assert.YAMLEq(t, `
profile_id: "42"
provision_id: run-1
status: installing
message: installing the system
started_at: "2026-12-01T10:00:00Z"
updated_at: "2026-12-01T10:05:00Z"
`, run(t, yamlGetFlags(), "42"))
	})
}

func TestProvisionStatus_ServerRefusals(t *testing.T) {
	tests := []struct {
		name    string
		service bmcrest.BaremetalServicer
		want    int
	}{
		{"no run for the profile", provisionStatusService{}, http.StatusNotFound},
		{"no provisioning backend", nil, http.StatusServiceUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := newProvisionStatusServer(t, tc.service)
			out, err := runBMC(t, tableGetFlags(),
				"provision-status", "--server-url", server.URL, "--profile-id", "42")
			var status ErrUnexpectedStatus
			require.ErrorAs(t, err, &status)
			assert.Equal(t, tc.want, status.StatusCode)
			assert.Empty(t, out)
		})
	}
}

func TestProvisionStatus_FlagErrors(t *testing.T) {
	_, err := runBMC(t, tableGetFlags(), "provision-status")
	require.ErrorAs(t, err, &ErrBMCNoMode{})

	_, err = runBMC(t, tableGetFlags(), "provision-status", "--server-url", "https://192.0.2.1:8443")
	require.ErrorAs(t, err, &ErrProfileIDRequired{})

	_, err = runBMC(t, tableGetFlags(), "provision-status", "--server-url", "https://192.0.2.1:8443",
		"--profile-id", "42", "--ca-cert", "testdata/no-such-bundle.pem")
	require.ErrorAs(t, err, &ErrCABundleLoadFailed{})
}

func TestProvisionStatus_StandaloneRefused(t *testing.T) {
	built := 0
	orig := newBMCClient
	newBMCClient = func(*bmc.Config, *slog.Logger) (bmc.Client, error) {
		built++
		return bmc.NewMockClient(), nil
	}
	t.Cleanup(func() { newBMCClient = orig })

	out, err := runBMC(t, tableGetFlags(), withArgs([]string{"provision-status"}, standaloneIPMIArgs...)...)
	var requires ErrBMCRequiresDaemon
	require.ErrorAs(t, err, &requires)
	assert.Equal(t, "provision-status", requires.Subcommand)
	assert.Empty(t, out)
	assert.Zero(t, built, "the refusal comes before any connection to the BMC")
}
