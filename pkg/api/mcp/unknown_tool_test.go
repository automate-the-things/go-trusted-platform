package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// callTool sends one tools/call for name through the server's dispatcher.
func callTool(t *testing.T, server *Server, name string) *mcpwire.JSONRPCResponse {
	t.Helper()
	return server.handleRequest(context.Background(), &mcpwire.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
		Params: map[string]interface{}{
			"name":      name,
			"arguments": map[string]interface{}{},
		},
	})
}

// TestToolsCall_UnknownToolIsMethodNotFound: a name the registry does not
// list is the caller's error and answers -32601 naming the tool, before
// authorization, including the removed service verbs (#3376).
func TestToolsCall_UnknownToolIsMethodNotFound(t *testing.T) {
	server := NewServer(newMockServiceProvider(), nil, newTestLogger())
	for _, name := range []string{"platform_not_a_real_tool", "start_service", "stop_service", "restart_service"} {
		t.Run(name, func(t *testing.T) {
			if server.tools.hasTool(name) {
				t.Fatalf("%s is registered; the test needs an unknown name", name)
			}
			resp := callTool(t, server, name)
			if resp.Error == nil {
				t.Fatalf("tools/call %s succeeded, want MethodNotFound", name)
			}
			if resp.Error.Code != mcpwire.MethodNotFound {
				t.Errorf("code = %d, want %d (MethodNotFound)", resp.Error.Code, mcpwire.MethodNotFound)
			}
			if !strings.Contains(resp.Error.Message, name) {
				t.Errorf("message %q does not name the tool %s", resp.Error.Message, name)
			}
			assertErrorDataOnWire(t, resp, name)
		})
	}
}

// TestToolsCall_EmptyToolNameKeepsErrorData: an empty name is an unknown
// tool too, and error.data still carries it on the wire as "" (#3393).
func TestToolsCall_EmptyToolNameKeepsErrorData(t *testing.T) {
	server := NewServer(newMockServiceProvider(), nil, newTestLogger())
	resp := callTool(t, server, "")
	if resp.Error == nil {
		t.Fatal("tools/call with an empty name succeeded, want MethodNotFound")
	}
	if resp.Error.Code != mcpwire.MethodNotFound {
		t.Errorf("code = %d, want %d (MethodNotFound)", resp.Error.Code, mcpwire.MethodNotFound)
	}
	assertErrorDataOnWire(t, resp, "")
}

// assertErrorDataOnWire encodes resp as a client receives it and checks that
// error.data is present and equals want.
func assertErrorDataOnWire(t *testing.T, resp *mcpwire.JSONRPCResponse, want string) {
	t.Helper()
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	var wire struct {
		Error map[string]json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	data, ok := wire.Error["data"]
	if !ok {
		t.Fatalf("error.data missing from %s", raw)
	}
	got, err := decodeErrorDataString(data)
	if err != nil {
		t.Fatalf("error.data: %v", err)
	}
	if got != want {
		t.Errorf("error.data = %q, want %q", got, want)
	}
}

// decodeErrorDataString decodes error.data as a JSON string. JSON null is
// refused: json.Unmarshal leaves a Go string unchanged on null, so decoding
// into a plain string would read "data": null as "" (#3401).
func decodeErrorDataString(data json.RawMessage) (string, error) {
	var got *string
	if err := json.Unmarshal(data, &got); err != nil {
		return "", fmt.Errorf("%s is not a string: %w", data, err)
	}
	if got == nil {
		return "", fmt.Errorf("%s is null, want a string", data)
	}
	return *got, nil
}

// TestDecodeErrorDataString_RefusesNull: the wire check tells "data": null
// from "data": "", so an empty tool name must arrive as "" (#3401).
func TestDecodeErrorDataString_RefusesNull(t *testing.T) {
	if _, err := decodeErrorDataString(json.RawMessage(`null`)); err == nil {
		t.Error(`error.data null decoded as a string, want an error`)
	}
	got, err := decodeErrorDataString(json.RawMessage(`""`))
	if err != nil || got != "" {
		t.Errorf(`error.data "" = %q, %v; want "", nil`, got, err)
	}
	if _, err := decodeErrorDataString(json.RawMessage(`42`)); err == nil {
		t.Error("error.data 42 decoded as a string, want an error")
	}
}

// TestToolsCall_RegisteredUnmappedToolIsInternalError: a listed tool with no
// permission mapping is a configuration gap and still fails closed with
// -32603; it is never authorized nor run (#3376).
func TestToolsCall_RegisteredUnmappedToolIsInternalError(t *testing.T) {
	server := NewServer(newMockServiceProvider(), nil, newTestLogger())
	const name = "platform_unmapped_test_tool"
	server.tools.addTool(mcpwire.ToolDefinition{Name: name, Description: "registered, no permission mapping"})
	if _, mapped := server.authChecker.toolPermissions[name]; mapped {
		t.Fatalf("%s has a permission mapping; the test needs an unmapped tool", name)
	}

	resp := callTool(t, server, name)
	if resp.Error == nil {
		t.Fatalf("tools/call %s succeeded, want InternalError", name)
	}
	if resp.Error.Code != mcpwire.InternalError {
		t.Errorf("code = %d, want %d (InternalError)", resp.Error.Code, mcpwire.InternalError)
	}
	if !strings.Contains(resp.Error.Message, "no permission mapping") {
		t.Errorf("message %q is not the unclassified-tool refusal", resp.Error.Message)
	}
}
