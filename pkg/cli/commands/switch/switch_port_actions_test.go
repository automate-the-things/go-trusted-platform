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
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// portAction is one mutating switch command under test.
type portAction struct {
	name      string
	operation string
	path      string
	body      string
	text      string
	jsonKey   string
	jsonValue interface{}
	run       func(*switchFlags, func() *cli.CommonFlags) error
}

func portActions() []portAction {
	return []portAction{
		{"enable", "enable-port", "/api/v1/switches/core-01/ports/Eth1%2F3/enable", "", "Action: enable", "action", "enable", runEnablePort},
		{"disable", "disable-port", "/api/v1/switches/core-01/ports/Eth1%2F3/disable", "", "Action: disable", "action", "disable", runDisablePort},
		{"set-vlan", "set-vlan", "/api/v1/switches/core-01/ports/Eth1%2F3/vlan", `{"vlan_id":200}`, "VLAN:   200", "vlan_id", float64(200), runSetVLAN},
	}
}

func actionFlags(serverURL string) *switchFlags {
	return &switchFlags{serverURL: serverURL, switchName: "core-01", port: "Eth1/3", vlan: 200}
}

func TestPortActions_PostAndReport(t *testing.T) {
	for _, a := range portActions() {
		t.Run(a.name+"/text", func(t *testing.T) {
			api := &fakeSwitchAPI{status: http.StatusOK}
			srv := api.start(t)

			out, err := captureStdout(t, func() error { return a.run(actionFlags(srv.URL), flagsFor(cli.OutputFormatTable)) })
			require.NoError(t, err)
			require.Len(t, api.requests, 1)
			assert.Equal(t, http.MethodPost, api.requests[0].method)
			assert.Equal(t, a.path, api.requests[0].path)
			assert.Equal(t, a.body, api.requests[0].body)
			assert.Contains(t, out, "Switch: core-01")
			assert.Contains(t, out, a.text)
			assert.Contains(t, out, "Status: ok")
		})
		t.Run(a.name+"/json", func(t *testing.T) {
			api := &fakeSwitchAPI{status: http.StatusOK}
			srv := api.start(t)

			out, err := captureStdout(t, func() error { return a.run(actionFlags(srv.URL), flagsFor(cli.OutputFormatJSON)) })
			require.NoError(t, err)
			var got map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(out), &got))
			assert.Equal(t, "core-01", got["switch"])
			assert.Equal(t, "Eth1/3", got["port"])
			assert.Equal(t, a.jsonValue, got[a.jsonKey])
			assert.Equal(t, "ok", got["status"])
		})
		t.Run(a.name+"/yaml", func(t *testing.T) {
			api := &fakeSwitchAPI{status: http.StatusOK}
			srv := api.start(t)

			out, err := captureStdout(t, func() error { return a.run(actionFlags(srv.URL), flagsFor(cli.OutputFormatYAML)) })
			require.NoError(t, err)
			assert.Contains(t, out, "switch: core-01\n")
			assert.Contains(t, out, "port: Eth1/3\n")
			assert.Contains(t, out, fmt.Sprintf("%s: %v\n", a.jsonKey, a.jsonValue))
			assert.Contains(t, out, "status: ok\n")
		})
	}
}
