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

package switchcmd

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/switchwire"
)

func TestRunPortStatus_RendersEachOutputFormat(t *testing.T) {
	tests := []struct {
		name   string
		format cli.OutputFormat
		check  func(t *testing.T, out string)
	}{
		{"key-value prints optional fields", cli.OutputFormatTable, func(t *testing.T, out string) {
			assert.Contains(t, out, "Trunk VLANs")
			assert.Contains(t, out, "10, 20")
			assert.Contains(t, out, "Native VLAN")
			assert.Contains(t, out, "99")
			assert.Contains(t, out, "uplink-a")
		}},
		{"json round-trips the status", cli.OutputFormatJSON, func(t *testing.T, out string) {
			var got switchwire.PortStatus
			require.NoError(t, json.Unmarshal([]byte(out), &got))
			assert.Equal(t, *samplePorts()[0], got)
		}},
		{"yaml names the port", cli.OutputFormatYAML, func(t *testing.T, out string) {
			assert.Contains(t, out, "Eth1/3")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeSwitchAPI{status: http.StatusOK, ports: samplePorts()}
			srv := api.start(t)
			flags := &switchFlags{serverURL: srv.URL, switchName: "core-01", port: "Eth1/3"}

			out, err := captureStdout(t, func() error { return runPortStatus(flags, flagsFor(tt.format)) })
			require.NoError(t, err)
			require.Len(t, api.requests, 1)
			assert.Equal(t, "/api/v1/switches/core-01/ports/Eth1%2F3", api.requests[0].path)
			tt.check(t, out)
		})
	}
}

func TestRunPortStatus_OmitsUnsetOptionalFields(t *testing.T) {
	api := &fakeSwitchAPI{status: http.StatusOK, ports: samplePorts()[1:]}
	srv := api.start(t)
	flags := &switchFlags{serverURL: srv.URL, switchName: "core-01", port: "Eth1/3"}

	out, err := captureStdout(t, func() error { return runPortStatus(flags, flagsFor(cli.OutputFormatTable)) })
	require.NoError(t, err)
	assert.Contains(t, out, "Eth1/4")
	assert.NotContains(t, out, "Trunk VLANs")
	assert.NotContains(t, out, "Native VLAN")
	assert.NotContains(t, out, "Description")
}
