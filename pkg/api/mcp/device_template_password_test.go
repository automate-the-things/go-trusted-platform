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

package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// TestDeviceTemplateTools_LeaveTheConfigPasswordOut verifies that no template
// tool shows the management password of a configuration, as text or as the
// encoded bytes, and that the backend's record keeps it.
func TestDeviceTemplateTools_LeaveTheConfigPasswordOut(t *testing.T) {
	registry, stub := newDeviceTemplateRegistry()
	password := base64.StdEncoding.EncodeToString([]byte("bmc of node one"))
	config := "hostname: edge-01\nbmc:\n  address: 192.0.2.10\n  password: " + password + "\n"
	fields := map[string]interface{}{"tenant_id": "tenant-1", "name": "edge", "role": "edge", "config": config}
	update := map[string]interface{}{"id": "9000", "tenant_id": "tenant-1", "name": "edge", "role": "edge", "config": config}

	for _, call := range []struct {
		tool string
		args map[string]interface{}
	}{
		{"device_template_create", fields},
		{"device_template_get", map[string]interface{}{"id": "9000"}},
		{"device_template_list", map[string]interface{}{}},
		{"device_template_update", update},
	} {
		result, err := registry.ExecuteTool(context.Background(), call.tool, call.args)
		if err != nil {
			t.Fatalf("%s: %v", call.tool, err)
		}
		reply, err := json.Marshal(result)
		if err != nil {
			t.Fatalf("%s: marshal the result: %v", call.tool, err)
		}
		if !strings.Contains(string(reply), "address: 192.0.2.10") {
			t.Errorf("%s does not show the configuration: %s", call.tool, reply)
		}
		if strings.Contains(string(reply), password) {
			t.Errorf("%s shows the management password", call.tool)
		}
		if got := string(stub.templates[9000].Config); got != config {
			t.Errorf("%s changed the stored configuration", call.tool)
		}
	}
}
