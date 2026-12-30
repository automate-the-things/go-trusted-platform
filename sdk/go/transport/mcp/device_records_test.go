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
	"encoding/json"
	"testing"

	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// deviceEntityJSON is the output of json.Marshal on a server-side
// entities.Device (pkg/device/entities/device.go), which this module cannot
// import.
const deviceEntityJSON = `{"id":9,"tenant_id":"t1","att_pub":"attest-pub","attest_cert":"attest-cert",` +
	`"ek_cert":"ek-cert","event_log":"AQID","hash_algo":11,"model":"r640","serial":"SN-1",` +
	`"hostname":"node-1.example.com","signing_pub":"signing-pub","network_port_id":"tap0",` +
	`"state":"registered","activated_at":"0001-01-01T00:00:00Z","last_attested_at":"0001-01-01T00:00:00Z",` +
	`"last_heartbeat_at":"0001-01-01T00:00:00Z","created_at":"2026-01-02T03:04:05Z",` +
	`"updated_at":"2026-01-02T03:04:05Z"}`

// TestDeviceMCP_RecordVerbs drives the four device record verbs against the
// tools' own argument names and the device entity JSON they answer with.
func TestDeviceMCP_RecordVerbs(t *testing.T) {
	entity := json.RawMessage(deviceEntityJSON)
	var calls []toolCall
	a := provisioningTestServer(t, map[string]interface{}{
		"device_register": entity,
		"device_get":      entity,
		"device_update":   entity,
		"device_list":     map[string]interface{}{"devices": []interface{}{entity}},
	}, &calls)
	c := platformv1.NewDeviceServiceClient(a.Connection())
	ctx := context.Background()
	want := &platformv1.Device{
		Id: 9, Serial: "SN-1", Model: "r640", Hostname: "node-1.example.com",
		AttestPub: "attest-pub", AttestCert: "attest-cert", EkCert: "ek-cert", SigningPub: "signing-pub",
		EventLog: []byte{1, 2, 3}, HashAlgoId: 11, NetworkPortId: "tap0",
	}

	check := func(verb string, got *platformv1.Device, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", verb, err)
		}
		if !proto.Equal(got, want) {
			t.Errorf("%s device = %v, want %v", verb, got, want)
		}
	}
	checkCall := func(i int, tool string, args map[string]interface{}) {
		t.Helper()
		if len(calls) != i+1 || calls[i].Name != tool {
			t.Fatalf("calls = %v, want call %d to be %s", calls, i, tool)
		}
		if len(calls[i].Arguments) != len(args) {
			t.Errorf("%s args = %v, want %v", tool, calls[i].Arguments, args)
		}
		for k, v := range args {
			if calls[i].Arguments[k] != v {
				t.Errorf("%s %s = %v, want %v", tool, k, calls[i].Arguments[k], v)
			}
		}
	}

	created, err := c.CreateDevice(ctx, &platformv1.CreateDeviceRequest{Device: want})
	check("create", created.GetDevice(), err)
	checkCall(0, "device_register", map[string]interface{}{
		"serial": "SN-1", "model": "r640", "ek_cert": "ek-cert", "attest_pub": "attest-pub",
		"attest_cert": "attest-cert", "signing_pub": "signing-pub", "hash_algo_id": float64(11),
		"network_port_id": "tap0",
	})
	if !created.GetStatus().GetSuccess() {
		t.Errorf("create status = %v, want success", created.GetStatus())
	}

	got, err := c.GetDevice(ctx, &platformv1.GetDeviceRequest{Id: 9})
	check("get", got.GetDevice(), err)
	checkCall(1, "device_get", map[string]interface{}{"device_id": "9"})

	updated, err := c.UpdateDevice(ctx, &platformv1.UpdateDeviceRequest{Device: want})
	check("update", updated.GetDevice(), err)
	checkCall(2, "device_update", map[string]interface{}{"device_id": "9", "serial": "SN-1", "model": "r640", "network_port_id": "tap0"})
	if !updated.GetStatus().GetSuccess() {
		t.Errorf("update status = %v, want success", updated.GetStatus())
	}

	list, err := c.ListDevices(ctx, &platformv1.ListDevicesRequest{
		Pagination: &platformv1.PaginationRequest{Page: 1, PageSize: 10},
	})
	if err != nil || len(list.GetDevices()) != 1 {
		t.Fatalf("list = %v, %v, want one device", list, err)
	}
	check("list", list.GetDevices()[0], nil)
	checkCall(3, "device_list", nil)
}
