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
		for tool := range exactNumberArgs {
			if !strings.HasPrefix(tool, "platform_luks_") {
				continue
			}
			t.Run(name+"/"+tool, func(t *testing.T) {
				server, stub := luksServer(luksToolScopes[tool])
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

// TestExactNumberArgsKeepTheirTokens checks that each exact argument, also one
// inside a list or an object, is decoded as the number the caller wrote, and
// that the tools which name one are registered.
func TestExactNumberArgsKeepTheirTokens(t *testing.T) {
	const token = "6.99999999999999999999"
	registry := NewToolRegistry(newMockServiceProvider(), newTestLogger())
	registered := map[string]bool{}
	for _, tool := range registry.ListTools() {
		registered[tool.Name] = true
	}
	for tool, names := range exactNumberArgs {
		if !registered[tool] && !strings.HasPrefix(tool, "platform_") {
			t.Errorf("%s is no registered tool", tool)
		}
		for _, name := range names {
			for shape, want := range map[string]interface{}{
				token:                      json.Number(token),
				"[" + token + "]":          []interface{}{json.Number(token)},
				`[{"port":` + token + `}]`: []interface{}{map[string]interface{}{"port": json.Number(token)}},
			} {
				req, err := decodeRequestLine([]byte(fmt.Sprintf(
					`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{%q:%s}}}`, tool, name, shape)))
				if err != nil {
					t.Fatalf("%s %s: %v", tool, name, err)
				}
				got := req.Params.(map[string]interface{})["arguments"].(map[string]interface{})[name]
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s %s = %#v, want %#v", tool, name, got, want)
				}
			}
		}
	}
}

// TestWholeNumberText checks the value of a number token, whatever its
// spelling, and that a huge exponent costs no more than a small one.
func TestWholeNumberText(t *testing.T) {
	huge := strings.Repeat("9", 64)
	for token, want := range map[string]string{
		"0": "0", "-0": "0", "0.0": "0", "0e999999999999999999999": "0",
		"7": "7", "-7": "-7", "7.0": "7", "7e0": "7", "70E-1": "7", "0.7e+1": "7", "1.5e1": "15", "120": "120",
		"18446744073709551616": "18446744073709551616",
		"1e300":                huge, "-1e300": "-" + huge, "1e999999999999999999999": huge,
	} {
		if got, ok := wholeNumberText(token); !ok || got != want {
			t.Errorf("wholeNumberText(%s) = %q, %v, want %q", token, got, ok, want)
		}
	}
	for _, token := range []string{"", "-", "x", "1.5", "-1.5", "15e-1", "6.99999999999999999999", "1e-999999999999999999999", "1ex"} {
		if got, ok := wholeNumberText(token); ok {
			t.Errorf("wholeNumberText(%s) = %q, want it refused", token, got)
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
