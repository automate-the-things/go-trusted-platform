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

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// removedServiceVerb is a service verb removed from every transport by row
// daemon #3329 (docs/daemon/api.md): the daemon answers each one as an
// unknown method, so no transport can start, stop or restart a service.
type removedServiceVerb struct {
	grpcMethod string
	quicOpcode byte
}

// removedServiceVerbs maps each removed CLI verb to its former gRPC method
// and QUIC opcode. The REST route is POST /api/v1/services/{name}/{verb} and
// the MCP tool platform_daemon_{verb}_service.
var removedServiceVerbs = map[string]removedServiceVerb{
	"start":   {grpcMethod: "/platform.v1.PlatformDaemon/StartService", quicOpcode: 0x8D},
	"stop":    {grpcMethod: "/platform.v1.PlatformDaemon/StopService", quicOpcode: 0x8E},
	"restart": {grpcMethod: "/platform.v1.PlatformDaemon/RestartService", quicOpcode: 0x8F},
}

// removedVerbProbeTimeout bounds each direct transport call.
const removedVerbProbeTimeout = 15 * time.Second

// assertRemovedServiceVerbUnknownOnTransports calls verb on serviceType
// straight against the daemon over gRPC, REST, QUIC and MCP and asserts that
// each answers it as an unknown method, never with a refusal of its own.
// After each transport's call, assertStatusUnchanged reads the named
// service's status and compares it with the status read before any call,
// and the retained reads (service list and status) run through that
// transport's SDK adapter and must answer as the Unix socket does.
func assertRemovedServiceVerbUnknownOnTransports(t *testing.T, ctx context.Context, verb, serviceType string,
	assertStatusUnchanged func(t *testing.T, after string)) {
	t.Helper()
	removed, ok := removedServiceVerbs[verb]
	require.True(t, ok, "no removed-verb entry for %q", verb)
	require.NotNil(t, assertStatusUnchanged, "a status check is required after each transport call")
	endpoints := GetServiceEndpoints()

	t.Run("gRPC", func(t *testing.T) {
		callCtx, cancel := context.WithTimeout(ctx, removedVerbProbeTimeout)
		defer cancel()
		conn, err := grpc.NewClient(endpoints.PlatformGRPC, helpers.GRPCTransportCredentials())
		require.NoError(t, err, "gRPC client for %s", endpoints.PlatformGRPC)
		defer conn.Close()

		err = conn.Invoke(callCtx, removed.grpcMethod, removedVerbGRPCRequest(t, serviceType), &emptypb.Empty{})
		require.Error(t, err, "%s must not answer OK", removed.grpcMethod)
		assert.Equal(t, codes.Unimplemented, status.Code(err),
			"%s must be an unknown method: %v", removed.grpcMethod, err)
		assertStatusUnchanged(t, "gRPC "+removed.grpcMethod)
		assertServiceReadsMatchUnix(t, ctx, platform.ProtocolGRPC, serviceType)
	})

	t.Run("REST", func(t *testing.T) {
		callCtx, cancel := context.WithTimeout(ctx, removedVerbProbeTimeout)
		defer cancel()
		path := "/api/v1/services/" + serviceType + "/" + verb
		req, err := http.NewRequestWithContext(callCtx, http.MethodPost,
			helpers.RESTBaseURL(endpoints.PlatformREST)+path, http.NoBody)
		require.NoError(t, err)
		resp, err := helpers.NewHTTPClient(removedVerbProbeTimeout).Do(req)
		require.NoError(t, err, "POST %s", path)
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		assert.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, resp.StatusCode,
			"POST %s must be an unknown route, answered %d: %s", path, resp.StatusCode, body)
		assertStatusUnchanged(t, "REST POST "+path)
		assertServiceReadsMatchUnix(t, ctx, platform.ProtocolREST, serviceType)
	})

	t.Run("QUIC", func(t *testing.T) {
		callCtx, cancel := context.WithTimeout(ctx, removedVerbProbeTimeout)
		defer cancel()
		conn, err := quicgo.DialAddr(callCtx, endpoints.PlatformQUIC, helpers.QUICTLSConfig(),
			&quicgo.Config{MaxIdleTimeout: removedVerbProbeTimeout})
		require.NoError(t, err, "QUIC dial %s", endpoints.PlatformQUIC)
		defer conn.CloseWithError(0, "")

		stream, err := conn.OpenStreamSync(callCtx)
		require.NoError(t, err)
		defer stream.Close()
		if dl, ok := callCtx.Deadline(); ok {
			require.NoError(t, stream.SetDeadline(dl))
		}
		payload, err := quicwire.EncodePayload(map[string]string{"name": serviceType})
		require.NoError(t, err)
		require.NoError(t, quicwire.WriteRequest(stream, &quicwire.Request{Opcode: removed.quicOpcode, Payload: payload}))
		resp, err := quicwire.ReadResponse(stream)
		require.NoError(t, err, "QUIC opcode 0x%02X response", removed.quicOpcode)

		// No handler and no permission entry: the opcode is refused
		// fail-closed as unclassified before any handler could run.
		assert.Equal(t, quicwire.StatusPermissionDenied, resp.Status,
			"opcode 0x%02X answered status 0x%02X: %s", removed.quicOpcode, resp.Status, resp.Payload)
		assert.Equal(t,
			fmt.Sprintf("QUIC operation not classified for authorization: opcode 0x%02X", removed.quicOpcode),
			string(resp.Payload))
		assertStatusUnchanged(t, fmt.Sprintf("QUIC opcode 0x%02X", removed.quicOpcode))
		assertServiceReadsMatchUnix(t, ctx, platform.ProtocolQUIC, serviceType)
	})

	t.Run("MCP", func(t *testing.T) {
		tool := "platform_daemon_" + verb + "_service"
		client := helpers.NewHTTPClient(removedVerbProbeTimeout)
		initErr := mcpCall(t, ctx, client, endpoints.PlatformMCP, "initialize", map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "cli-integration", "version": "1.0.0"},
		})
		require.Nil(t, initErr, "MCP initialize")
		rpcErr := mcpCall(t, ctx, client, endpoints.PlatformMCP, "tools/call", map[string]any{
			"name":      tool,
			"arguments": map[string]any{"name": serviceType},
		})
		require.NotNil(t, rpcErr, "tools/call %s must answer an error", tool)
		// The tool has no permission entry, so it is refused fail-closed
		// before the tool registry, which no longer holds it.
		assert.Equal(t, -32603, rpcErr.Code)
		assert.Equal(t, "tool '"+tool+"' has no permission mapping and cannot be authorized", rpcErr.Message)
		assertStatusUnchanged(t, "MCP tools/call "+tool)
		assertServiceReadsMatchUnix(t, ctx, platform.ProtocolMCP, serviceType)
	})
}

// removedVerbGRPCRequest builds a request naming serviceType that is
// wire-compatible with the removed StartServiceRequest, StopServiceRequest
// and RestartServiceRequest: each carried the ServiceType enum as field 1
// ("service"), the same field GetServiceStatusRequest carries.
func removedVerbGRPCRequest(t *testing.T, serviceType string) *platformv1.GetServiceStatusRequest {
	t.Helper()
	value, ok := platformv1.ServiceType_value["SERVICE_TYPE_"+strings.ToUpper(serviceType)]
	require.True(t, ok, "no gRPC ServiceType for %q", serviceType)
	require.NotZero(t, value, "gRPC ServiceType for %q must not be unspecified", serviceType)
	return &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType(value)}
}

// mcpRPCError is a JSON-RPC error object.
type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// mcpCall sends one JSON-RPC request to the MCP endpoint and returns its
// error object, nil when the call answered a result.
func mcpCall(t *testing.T, ctx context.Context, client *http.Client, endpoint, method string, params any) *mcpRPCError {
	t.Helper()
	callCtx, cancel := context.WithTimeout(ctx, removedVerbProbeTimeout)
	defer cancel()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, helpers.MCPEndpointURL(endpoint), bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	require.NoError(t, err, "MCP %s", method)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var rpc struct {
		Result json.RawMessage `json:"result"`
		Error  *mcpRPCError    `json:"error"`
	}
	require.NoError(t, json.Unmarshal(raw, &rpc), "MCP %s answered %d: %s", method, resp.StatusCode, raw)
	return rpc.Error
}
