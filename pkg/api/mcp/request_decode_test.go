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
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// TestKeyslotNumberReachesToolUnrounded sends a keyslot whose fraction a
// float64 loses over each transport and checks the tool's handler receives
// the number as the caller wrote it.
func TestKeyslotNumberReachesToolUnrounded(t *testing.T) {
	const slot = "2.99999999999999999999"
	transports := map[string]func(*Server, string) []byte{
		"http": func(server *Server, body string) []byte {
			rec := httptest.NewRecorder()
			server.handleHTTPRequest(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body)))
			return rec.Body.Bytes()
		},
		"stdio": func(server *Server, body string) []byte {
			var out bytes.Buffer
			server.handleStdioRequests(strings.NewReader(body+"\n"), &out)
			return out.Bytes()
		},
	}
	for name, send := range transports {
		for tool, scope := range luksToolScopes {
			if len(exactNumberArgs[tool]) == 0 {
				continue
			}
			t.Run(name+"/"+tool, func(t *testing.T) {
				server, stub := luksServer(scope)
				reply := send(server, fmt.Sprintf(
					`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{"_token":"tok","device":"/dev/sda","slot":%s}}}`,
					tool, slot))

				var resp mcpwire.JSONRPCResponse
				if err := json.Unmarshal(reply, &resp); err != nil {
					t.Fatalf("reply %q: %v", reply, err)
				}
				if resp.Error != nil {
					t.Fatalf("error = %+v", resp.Error)
				}
				if stub.luksSlot != json.Number(slot) {
					t.Errorf("slot = %v (%T), want the number %s as sent", stub.luksSlot, stub.luksSlot, slot)
				}
			})
		}
	}
}

// TestDecodeRequestLine checks what the exact numbers must not change: other
// tools' numbers stay float64, absent params stay nil, and a malformed line
// is refused.
func TestDecodeRequestLine(t *testing.T) {
	valid := map[string]struct {
		line string
		want interface{}
	}{
		"no params":   {`{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil},
		"null params": {`{"jsonrpc":"2.0","id":1,"method":"ping","params":null}`, nil},
		"list params": {`{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}`, []interface{}{float64(1)}},
		"other tool": {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"slot":3}}}`,
			map[string]interface{}{"name": "x", "arguments": map[string]interface{}{"slot": float64(3)}}},
		"slot is no number": {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"platform_luks_remove_key","arguments":{"slot":"3"}}}`,
			map[string]interface{}{"name": "platform_luks_remove_key", "arguments": map[string]interface{}{"slot": "3"}}},
	}
	for name, tc := range valid {
		t.Run(name, func(t *testing.T) {
			req, err := decodeRequestLine([]byte(tc.line))
			if err != nil {
				t.Fatalf("decodeRequestLine: %v", err)
			}
			if req.JSONRPC != "2.0" || req.ID != float64(1) || !reflect.DeepEqual(req.Params, tc.want) {
				t.Errorf("request = %+v, want params %v", req, tc.want)
			}
		})
	}

	for name, line := range map[string]string{
		"not JSON":         `{"jsonrpc":`,
		"trailing data":    `{"jsonrpc":"2.0","id":1,"method":"ping"} {}`,
		"number too large": `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"n":1e999}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if req, err := decodeRequestLine([]byte(line)); err == nil {
				t.Errorf("decodeRequestLine = %+v, want an error", req)
			}
		})
	}
}
