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

func TestRunListPorts_RendersEachOutputFormat(t *testing.T) {
	tests := []struct {
		name   string
		format cli.OutputFormat
		check  func(t *testing.T, out string)
	}{
		{"table joins trunk VLANs", cli.OutputFormatTable, func(t *testing.T, out string) {
			assert.Contains(t, out, "Eth1/3")
			assert.Contains(t, out, "10,20")
			assert.Contains(t, out, "uplink-a")
			assert.Contains(t, out, "200")
		}},
		{"json round-trips the ports", cli.OutputFormatJSON, func(t *testing.T, out string) {
			var got []*switchwire.PortStatus
			require.NoError(t, json.Unmarshal([]byte(out), &got))
			assert.Equal(t, samplePorts(), got)
		}},
		{"yaml names every port", cli.OutputFormatYAML, func(t *testing.T, out string) {
			assert.Contains(t, out, "Eth1/3")
			assert.Contains(t, out, "Eth1/4")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeSwitchAPI{status: http.StatusOK, ports: samplePorts()}
			srv := api.start(t)
			flags := &switchFlags{serverURL: srv.URL, switchName: "core-01"}

			out, err := captureStdout(t, func() error { return runListPorts(flags, flagsFor(tt.format)) })
			require.NoError(t, err)
			require.Len(t, api.requests, 1)
			assert.Equal(t, http.MethodGet, api.requests[0].method)
			assert.Equal(t, "/api/v1/switches/core-01/ports", api.requests[0].path)
			tt.check(t, out)
		})
	}
}
