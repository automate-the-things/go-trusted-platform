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

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// GetTokenClaims makes scopedCallers the AuthManager of an MCP server, which
// decides with AuthorizeToken and does not read claims.
func (c scopedCallers) GetTokenClaims(context.Context, string) (map[string]interface{}, error) {
	return nil, assert.AnError
}

// bgpVerbScopes is the scope of each verb bgpVerbs calls.
var bgpVerbScopes = map[string]string{
	"status": "sdn:read", "peers": "sdn:read", "prefixes": "sdn:read",
	"announce": "sdn:write", "withdraw": "sdn:write",
}

// bgpVerbCaller calls every BGP verb over one listener with a bearer token.
type bgpVerbCaller func(t *testing.T, svc *GatewayService, token string) map[string]codes.Code

func bgpCodesOverGRPC(t *testing.T, svc *GatewayService, token string) map[string]codes.Code {
	out := map[string]codes.Code{}
	for verb, err := range bgpVerbs(asCaller(token), serveBGPOverGRPC(t, svc)) {
		out[verb] = status.Code(err)
	}
	return out
}

func bgpCodesOverREST(t *testing.T, svc *GatewayService, token string) map[string]codes.Code {
	restServer := serveBGPOverREST(t, svc)
	out := map[string]codes.Code{}
	for i, verb := range []string{"status", "peers", "prefixes", "announce", "withdraw"} {
		route := bgpRESTRoutes[i]
		switch code, body := doJSONAs(t, restServer, token, route.method, route.path, route.body); {
		case code < http.StatusMultipleChoices:
			out[verb] = codes.OK
		case code == http.StatusForbidden:
			out[verb] = codes.PermissionDenied
		default:
			t.Errorf("%s: HTTP %d: %s", verb, code, body)
		}
	}
	return out
}

func bgpCodesOverQUIC(t *testing.T, svc *GatewayService, token string) map[string]codes.Code {
	logger := logging.DefaultLogger()
	h, err := NewQUICServiceHandler(logger,
		WithQUICAuthMiddleware(quic.NewAuthMiddleware(quic.WithQUICTokenValidator(scopedCallers{bgpCallers()}))),
		WithQUICGatewayHandler(quic.NewGatewayHandler(logger, newFullGatewayQUICAdapter(nil, nil, nil, nil, svc, nil))))
	require.NoError(t, err)

	out := map[string]codes.Code{}
	for verb, call := range map[string]struct {
		subOpcode byte
		body      any
	}{
		"status":   {quicwire.OpGatewayBGPStatus, struct{}{}},
		"peers":    {quicwire.OpGatewayBGPPeers, struct{}{}},
		"prefixes": {quicwire.OpGatewayListPrefixes, quic.GatewayListPrefixesRequest{}},
		"announce": {quicwire.OpGatewayAnnouncePrefix, quic.GatewayAnnouncePrefixRequest{Prefix: routedPrefix}},
		"withdraw": {quicwire.OpGatewayWithdrawPrefix, quic.GatewayWithdrawPrefixRequest{Prefix: routedPrefix}},
	} {
		encoded, err := quicwire.EncodePayload(call.body)
		require.NoError(t, err)
		resp := h.HandleRequest(context.Background(), &quicwire.Request{
			Opcode: quicwire.OpGatewayCategory, Payload: append([]byte{call.subOpcode}, encoded...), Token: token,
		})
		switch resp.Status {
		case quicwire.StatusOK:
			out[verb] = codes.OK
		case quicwire.StatusPermissionDenied:
			out[verb] = codes.PermissionDenied
		default:
			t.Errorf("%s: QUIC status %d: %s", verb, resp.Status, resp.Payload)
		}
	}
	return out
}

func bgpCodesOverMCP(t *testing.T, svc *GatewayService, token string) map[string]codes.Code {
	config := mcp.DefaultConfig()
	config.AuthManager = scopedCallers{bgpCallers()}
	handler := mcp.NewServer(NewMCPServiceProvider(&MCPServiceProviderConfig{GatewayBGP: svc}), config, logging.DefaultLogger()).Handler()

	out := map[string]codes.Code{}
	for verb := range bgpVerbScopes {
		body, err := json.Marshal(mcpwire.JSONRPCRequest{JSONRPC: "2.0", ID: 1, Method: "tools/call", Params: map[string]any{
			"name": "gateway_bgp_" + verb, "arguments": map[string]any{"prefix": routedPrefix},
		}})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var resp mcpwire.JSONRPCResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		switch {
		case resp.Error == nil:
			out[verb] = codes.OK
		case resp.Error.Code == mcpwire.PermissionDenied:
			out[verb] = codes.PermissionDenied
		default:
			t.Errorf("%s: MCP error %d: %s", verb, resp.Error.Code, resp.Error.Message)
		}
	}
	return out
}

// An administrator of the system tenant is served the verbs of the scope the
// token holds and no other. Tenant and role are right for every verb here, so
// only the scope check of the listener can refuse one, and a refused verb
// calls neither the routing process nor the supervisor.
func TestGatewayBGP_AnAdministratorsTokenIsHeldToItsScope(t *testing.T) {
	for listener, call := range map[string]bgpVerbCaller{
		"gRPC": bgpCodesOverGRPC, "REST": bgpCodesOverREST, "QUIC": bgpCodesOverQUIC, "MCP": bgpCodesOverMCP,
	} {
		for token, held := range map[string]string{bgpReadAdminToken: "sdn:read", bgpWriteAdminToken: "sdn:write"} {
			t.Run(listener+" with "+held, func(t *testing.T) {
				supervisor, routing := &fakeRouting{}, &fakeRouting{}
				svc := newRoutedGatewayService(t, supervisor, routing)

				want, served := map[string]codes.Code{}, int32(0)
				for verb, scope := range bgpVerbScopes {
					want[verb] = codes.PermissionDenied
					if scope == held {
						want[verb] = codes.OK
						served++
					}
				}
				assert.Equal(t, want, call(t, svc, token))
				assert.Equal(t, served, routing.calls.Load(), "calls of the routing process")
				assert.Zero(t, supervisor.calls.Load(), "calls of the supervisor")
			})
		}
	}
}
