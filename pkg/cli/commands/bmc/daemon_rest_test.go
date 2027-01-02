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
	"strconv"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	bmcrest "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

const (
	restTestISO = "https://images.example.com/os.iso"

	// restUnsupportedProfile is the profile whose controller cannot report MAC
	// addresses.
	restUnsupportedProfile = "43"
)

// restBMCService answers the operations the daemon-mode verbs reach. Any other
// method panics through the nil embedded interface.
type restBMCService struct {
	bmcrest.BMCServicer
}

func (restBMCService) PowerOn(context.Context, uint64) error { return nil }

func (restBMCService) PowerOff(context.Context, uint64) error { return nil }

func (restBMCService) PowerReset(context.Context, uint64) error { return nil }

func (restBMCService) PowerCycle(context.Context, uint64) error { return nil }

func (restBMCService) PowerStatus(context.Context, uint64) (bmc.PowerState, error) {
	return bmc.PowerState("on"), nil
}

func (restBMCService) SetBootDevice(context.Context, uint64, bmc.BootDevice, bool) error {
	return nil
}

func (restBMCService) GetBootDevice(context.Context, uint64) (bmc.BootDevice, error) {
	return bmc.BootDevice("pxe"), nil
}

func (restBMCService) MountISO(context.Context, uint64, string) error { return nil }

func (restBMCService) UnmountISO(context.Context, uint64) error { return nil }

func (restBMCService) VirtualMediaStatus(context.Context, uint64) (*bmc.VirtualMediaInfo, error) {
	return &bmc.VirtualMediaInfo{Mounted: true, ImageURL: restTestISO, MediaType: "iso"}, nil
}

func (restBMCService) GetSystemInfo(context.Context, uint64) (*bmc.SystemInfo, error) {
	return &bmc.SystemInfo{
		Manufacturer:    "ExampleCorp",
		Product:         "Model-9",
		SerialNumber:    "SN-1",
		FirmwareVersion: "1.2.3",
		BIOSVersion:     "4.5.6",
		PowerState:      bmc.PowerState("on"),
		Health:          "warning",
	}, nil
}

// DiscoverMACs answers two addresses, and refuses restUnsupportedProfile as a
// controller that cannot report its host's addresses.
func (restBMCService) DiscoverMACs(_ context.Context, profileID uint64) ([]string, error) {
	if strconv.FormatUint(profileID, 10) == restUnsupportedProfile {
		return nil, bmc.ErrMACDiscoveryUnsupported{Protocol: bmc.ProtocolIPMI}
	}
	return []string{"00:25:90:aa:bb:01", "00:25:90:aa:bb:02"}, nil
}

// newBMCRESTServer serves the real platformd BMC handler, so these tests read
// the bodies the daemon sends rather than bodies the CLI's own types encode.
func newBMCRESTServer(t *testing.T) *httptest.Server {
	t.Helper()
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	h, err := bmcrest.NewHandler(bmcrest.HandlerParams{
		Logger:         logger,
		BMCService:     restBMCService{},
		ResponseWriter: response.NewResponseWriter(logger, nil),
	})
	require.NoError(t, err)

	router := mux.NewRouter()
	api := router.PathPrefix("/api/v1/bmc/{profileID:[0-9]+}").Subrouter()
	api.HandleFunc("/power", h.PowerAction).Methods(http.MethodPost)
	api.HandleFunc("/power", h.PowerStatus).Methods(http.MethodGet)
	api.HandleFunc("/boot-device", h.SetBootDevice).Methods(http.MethodPost)
	api.HandleFunc("/boot-device", h.GetBootDevice).Methods(http.MethodGet)
	api.HandleFunc("/virtual-media", h.MountISO).Methods(http.MethodPost)
	api.HandleFunc("/virtual-media", h.UnmountISO).Methods(http.MethodDelete)
	api.HandleFunc("/virtual-media", h.VirtualMediaStatus).Methods(http.MethodGet)
	api.HandleFunc("/system-info", h.GetSystemInfo).Methods(http.MethodGet)
	api.HandleFunc("/macs", h.DiscoverMACs).Methods(http.MethodGet)

	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server
}

func TestDaemonVerbs_PrintWhatTheRESTHandlerSends_JSON(t *testing.T) {
	server := newBMCRESTServer(t)

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"power-on", []string{"power-on"},
			`{"profile_id":"42","action":"on","status":"ok"}`},
		{"power-off", []string{"power-off"},
			`{"profile_id":"42","action":"off","status":"ok"}`},
		{"power-reset", []string{"power-reset"},
			`{"profile_id":"42","action":"reset","status":"ok"}`},
		{"power-cycle", []string{"power-cycle"},
			`{"profile_id":"42","action":"cycle","status":"ok"}`},
		{"power-status", []string{"power-status"},
			`{"profile_id":"42","power_state":"on"}`},
		{"set-boot-device once", []string{"set-boot-device", "--device", "pxe"},
			`{"profile_id":"42","device":"pxe","persistent":false}`},
		{"set-boot-device persistent", []string{"set-boot-device", "--device", "pxe", "--persistent"},
			`{"profile_id":"42","device":"pxe","persistent":true}`},
		{"get-boot-device", []string{"get-boot-device"},
			`{"profile_id":"42","device":"pxe","persistent":false}`},
		{"mount-iso", []string{"mount-iso", "--iso-url", restTestISO},
			`{"profile_id":"42","action":"mount","status":"ok","iso_url":"` + restTestISO + `"}`},
		{"unmount-iso", []string{"unmount-iso"},
			`{"profile_id":"42","action":"unmount","status":"ok"}`},
		{"media-status", []string{"media-status"},
			`{"profile_id":"42","mounted":true,"iso_url":"` + restTestISO + `"}`},
		{"system-info", []string{"system-info"},
			`{"profile_id":"42","manufacturer":"ExampleCorp","model":"Model-9","serial_number":"SN-1",
			  "bios_version":"4.5.6","bmc_version":"1.2.3","power_state":"on","health":"warning"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runBMC(t, jsonGetFlags(),
				withArgs(tc.args, "--server-url", server.URL, "--profile-id", "42")...)
			require.NoError(t, err)
			assert.JSONEq(t, tc.want, out)
		})
	}
}

func TestDaemonVerbs_PrintWhatTheRESTHandlerSends_Table(t *testing.T) {
	server := newBMCRESTServer(t)

	tests := []struct {
		verb string
		want string
	}{
		{"power-status", "Profile:     42\nPower State: on\n"},
		{"media-status", "Profile: 42\nMounted: true\nISO URL: " + restTestISO + "\n"},
		{"system-info", "Profile:       42\n" +
			"Manufacturer:  ExampleCorp\n" +
			"Model:         Model-9\n" +
			"Serial Number: SN-1\n" +
			"BIOS Version:  4.5.6\n" +
			"BMC Version:   1.2.3\n" +
			"Power State:   on\n" +
			"Health:        warning\n"},
	}
	for _, tc := range tests {
		t.Run(tc.verb, func(t *testing.T) {
			out, err := runBMC(t, tableGetFlags(),
				tc.verb, "--server-url", server.URL, "--profile-id", "42")
			require.NoError(t, err)
			assert.Equal(t, tc.want, out)
		})
	}
}
