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

//go:build integration

package luks

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	lukssdk "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/luks"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

const cannedDevice = "/dev/loop0"

// newCannedMCPAdapter returns an adapter whose server answers a call of tool
// with output, the tool's JSON text, and any other request with an error.
func newCannedMCPAdapter(t *testing.T, tool, output string) *MCPAdapter {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int64  `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		answer := map[string]interface{}{"jsonrpc": "2.0", "id": req.ID}
		if req.Method == "tools/call" && req.Params.Name == tool {
			answer["result"] = mcpwire.CallToolResult{
				Content: []mcpwire.ContentBlock{{Type: mcpwire.ContentTypeText, Text: output}},
			}
		} else {
			answer["error"] = jsonRPCError{Code: -32601, Message: "unexpected call " + req.Method + " " + req.Params.Name}
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(answer); err != nil {
			t.Errorf("encode the canned answer: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	return &MCPAdapter{endpoint: srv.URL, httpClient: srv.Client()}
}

// The daemon marshals its result structs without JSON tags, so the keys are
// the Go field names. Every field of every struct answer must survive.
func TestMCPAdapter_ReadsTheDaemonResultShape(t *testing.T) {
	const slotsJSON = `[{"Slot":0,"Type":"passphrase","KeySize":64,"Priority":1},` +
		`{"Slot":1,"Type":"fido2","KeySize":64,"Priority":2},` +
		`{"Slot":2,"Type":"tpm","KeySize":32,"Priority":1},` +
		`{"Slot":3,"Type":"recovery","KeySize":64,"Priority":0}]`
	slots := []lukssdk.Keyslot{
		{Slot: 0, Type: lukssdk.KeyTypePassphrase, KeySize: 64, Priority: 1},
		{Slot: 1, Type: lukssdk.KeyTypeFIDO2, KeySize: 64, Priority: 2},
		{Slot: 2, Type: lukssdk.KeyTypeTPM, KeySize: 32, Priority: 1},
		{Slot: 3, Type: lukssdk.KeyTypeRecovery, KeySize: 64, Priority: 0},
	}

	cases := []struct {
		tool   string
		output string
		call   func(context.Context, *MCPAdapter) (interface{}, error)
		want   interface{}
	}{
		{
			tool: mcpToolStatus,
			output: `{"Device":"/dev/loop0","IsLUKS":true,"Version":2,"UUID":"uuid-1","Label":"data",` +
				`"Cipher":"aes-xts-plain64","ActiveSlots":[0,3]}`,
			call: func(ctx context.Context, m *MCPAdapter) (interface{}, error) {
				return m.Status(ctx, &lukssdk.StatusRequest{Device: cannedDevice})
			},
			want: &lukssdk.StatusResponse{
				Device: cannedDevice, IsLUKS: true, Version: 2, UUID: "uuid-1", Label: "data",
				Cipher: "aes-xts-plain64", ActiveSlots: []int32{0, 3},
			},
		},
		{
			tool:   mcpToolListSlots,
			output: `{"Device":"/dev/loop0","Slots":` + slotsJSON + `}`,
			call: func(ctx context.Context, m *MCPAdapter) (interface{}, error) {
				return m.ListSlots(ctx, &lukssdk.ListSlotsRequest{Device: cannedDevice})
			},
			want: &lukssdk.ListSlotsResponse{Device: cannedDevice, Slots: slots},
		},
		{
			tool: mcpToolInfo,
			output: `{"Device":"/dev/loop0","UUID":"uuid-1","Label":"data","Version":2,` +
				`"Cipher":"aes-xts-plain64","KeySize":512,"SectorSize":4096,"Slots":` + slotsJSON +
				`,"MetadataJSON":"{\"keyslots\":{}}"}`,
			call: func(ctx context.Context, m *MCPAdapter) (interface{}, error) {
				return m.Info(ctx, &lukssdk.InfoRequest{Device: cannedDevice})
			},
			want: &lukssdk.InfoResponse{
				Device: cannedDevice, UUID: "uuid-1", Label: "data", Version: 2,
				Cipher: "aes-xts-plain64", KeySize: 512, SectorSize: 4096, Slots: slots,
				MetadataJSON: `{"keyslots":{}}`,
			},
		},
		{
			tool:   mcpToolEnrollPassphrase,
			output: `{"Slot":1}`,
			call: func(ctx context.Context, m *MCPAdapter) (interface{}, error) {
				return m.EnrollPassphrase(ctx, &lukssdk.EnrollPassphraseRequest{Device: cannedDevice})
			},
			want: &lukssdk.EnrollPassphraseResponse{Slot: 1},
		},
		{
			tool:   mcpToolEnrollFIDO2,
			output: `{"Slot":2,"TokenID":"5"}`,
			call: func(ctx context.Context, m *MCPAdapter) (interface{}, error) {
				return m.EnrollFIDO2(ctx, &lukssdk.EnrollFIDO2Request{Device: cannedDevice})
			},
			want: &lukssdk.EnrollFIDO2Response{Slot: 2, TokenID: "5"},
		},
		{
			tool:   mcpToolEnrollTPM,
			output: `{"Slot":3,"TokenID":"6"}`,
			call: func(ctx context.Context, m *MCPAdapter) (interface{}, error) {
				return m.EnrollTPM(ctx, &lukssdk.EnrollTPMRequest{Device: cannedDevice})
			},
			want: &lukssdk.EnrollTPMResponse{Slot: 3, TokenID: "6"},
		},
		{
			tool:   mcpToolEnrollRecovery,
			output: `{"Slot":4,"RecoveryKey":"aaaa-bbbb"}`,
			call: func(ctx context.Context, m *MCPAdapter) (interface{}, error) {
				return m.EnrollRecovery(ctx, &lukssdk.EnrollRecoveryRequest{Device: cannedDevice})
			},
			want: &lukssdk.EnrollRecoveryResponse{Slot: 4, RecoveryKey: "aaaa-bbbb"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			got, err := tc.call(context.Background(), newCannedMCPAdapter(t, tc.tool, tc.output))
			if err != nil {
				t.Fatalf("%s: %v", tc.tool, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s = %+v, want %+v", tc.tool, got, tc.want)
			}
		})
	}
}

// A keyslot type the SDK does not know is a failed call, not an empty type.
func TestMCPAdapter_RefusesAnUnknownKeyslotType(t *testing.T) {
	m := newCannedMCPAdapter(t, mcpToolListSlots, `{"Device":"/dev/loop0","Slots":[{"Slot":0,"Type":"other"}]}`)
	resp, err := m.ListSlots(context.Background(), &lukssdk.ListSlotsRequest{Device: cannedDevice})
	var unknown *lukssdk.ErrUnknownWireValue
	if !errors.As(err, &unknown) {
		t.Fatalf("ListSlots = %+v, %v, want ErrUnknownWireValue", resp, err)
	}
}
