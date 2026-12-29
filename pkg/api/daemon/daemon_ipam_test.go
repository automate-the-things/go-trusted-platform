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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const (
	ipamPoolsRESTPath = "/api/v1/sdn/gateway/ipam/pools"

	// seededPoolID and seededPoolCIDR are the pool the allocator holds
	// before the daemon is built, as after the application's SDN start.
	seededPoolID   = "seeded"
	seededPoolCIDR = "192.0.2.0/24"

	// apiPoolCIDR is the range of the pools these tests create; it does not
	// overlap seededPoolCIDR.
	apiPoolCIDR = "198.51.100.0/24"
)

// ipamTransport drives the pool verbs of one built daemon over one transport.
type ipamTransport struct {
	name   string
	list   func(*testing.T) []string
	create func(*testing.T, string) string // answers the new pool's ID
	remove func(*testing.T, string)
}

// newIPAMDaemon builds a daemon with New, as platformd does, that is given
// alloc, and returns the pool verbs of each transport it built. The daemon
// is never started: each call enters at the transport's own request handler.
// The Unix socket serves the same gRPC gateway service as the TCP listener.
func newIPAMDaemon(t *testing.T, alloc ipam.Allocator) []ipamTransport {
	t.Helper()
	config := testConfig(filepath.Join(t.TempDir(), "daemon.sock"))
	config.EnableREST = true
	config.EnableQUIC = true
	config.EnableMCP = true
	config.PlatformTenantID = iamRESTSystemTenant
	config.IPAMAllocator = alloc
	key := newPTIssuerKey(t)
	config.PlatformToken = PlatformTokenConfig{
		Enabled:     true,
		Issuer:      testPTIssuer,
		JWKSURL:     key.jwksHandler(t).URL,
		Audience:    testPTAudience,
		AllowBearer: true,
		AuthzMode:   "offline",
	}

	d, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() {
		// The daemon was never started, which Stop reports.
		if err := d.Stop(context.Background()); err != nil {
			assert.ErrorIs(t, err, ErrDaemonNotRunning{})
		}
	})
	require.NotNil(t, d.gatewayGRPCService)
	require.NotNil(t, d.concreteRestServer)
	require.NotNil(t, d.quicHandler)
	require.NotNil(t, d.mcpProvider)

	token := key.sign(t, "operator", iamRESTSystemTenant, []string{"sdn:read", "sdn:write", "sdn:delete"})
	return []ipamTransport{
		grpcIPAMTransport(d),
		restIPAMTransport(d, token),
		quicIPAMTransport(d, token),
		mcpIPAMTransport(d),
	}
}

func grpcIPAMTransport(d *Daemon) ipamTransport {
	ctx := context.Background()
	return ipamTransport{
		name: "gRPC",
		list: func(t *testing.T) []string {
			resp, err := d.gatewayGRPCService.ListIPAMPools(ctx, &platformv1.ListIPAMPoolsRequest{})
			require.NoError(t, err)
			var ids []string
			for _, pool := range resp.GetPools() {
				ids = append(ids, pool.GetId())
			}
			return ids
		},
		create: func(t *testing.T, name string) string {
			_, err := d.gatewayGRPCService.CreateIPAMPool(ctx, &platformv1.CreateIPAMPoolRequest{Id: name, Name: name, Cidr: apiPoolCIDR})
			require.NoError(t, err)
			return name
		},
		remove: func(t *testing.T, id string) {
			_, err := d.gatewayGRPCService.DeleteIPAMPool(ctx, &platformv1.DeleteIPAMPoolRequest{Id: id})
			require.NoError(t, err)
		},
	}
}

func restIPAMTransport(d *Daemon, token string) ipamTransport {
	call := func(t *testing.T, method, path, body string) []byte {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		d.concreteRestServer.Router().ServeHTTP(rec, req)
		require.Equal(t, 2, rec.Code/100, "%s %s: %d %s", method, path, rec.Code, rec.Body.String())
		return rec.Body.Bytes()
	}
	return ipamTransport{
		name: "REST",
		list: func(t *testing.T) []string {
			var resp rest.IPAMPoolListResponse
			require.NoError(t, json.Unmarshal(call(t, http.MethodGet, ipamPoolsRESTPath, ""), &resp))
			var ids []string
			for i := range resp.Pools {
				ids = append(ids, resp.Pools[i].ID)
			}
			return ids
		},
		create: func(t *testing.T, name string) string {
			call(t, http.MethodPost, ipamPoolsRESTPath, `{"id":"`+name+`","name":"`+name+`","cidr":"`+apiPoolCIDR+`"}`)
			return name
		},
		remove: func(t *testing.T, id string) {
			call(t, http.MethodDelete, ipamPoolsRESTPath+"/"+id, "")
		},
	}
}

func quicIPAMTransport(d *Daemon, token string) ipamTransport {
	call := func(t *testing.T, subOpcode byte, body any) []byte {
		t.Helper()
		encoded, err := quicwire.EncodePayload(body)
		require.NoError(t, err)
		resp := d.quicHandler.HandleRequest(context.Background(), &quicwire.Request{
			Opcode: quicwire.OpIPAMCategory, Token: token, Payload: append([]byte{subOpcode}, encoded...),
		})
		require.NotNil(t, resp)
		require.Equal(t, quicwire.StatusOK, resp.Status, "%s", resp.Payload)
		return resp.Payload
	}
	return ipamTransport{
		name: "QUIC",
		list: func(t *testing.T) []string {
			var resp quicwire.GatewayListIPAMPoolsResponse
			payload := call(t, quicwire.OpGatewayListIPAMPools, &quicwire.GatewayListIPAMPoolsRequest{})
			require.NoError(t, quicwire.DecodePayload(payload, &resp))
			var ids []string
			for _, pool := range resp.Pools {
				ids = append(ids, pool.ID)
			}
			return ids
		},
		create: func(t *testing.T, name string) string {
			call(t, quicwire.OpGatewayCreateIPAMPool, &quicwire.GatewayCreateIPAMPoolRequest{ID: name, Name: name, CIDR: apiPoolCIDR})
			return name
		},
		remove: func(t *testing.T, id string) {
			call(t, quicwire.OpGatewayDeleteIPAMPool, &quicwire.GatewayDeleteIPAMPoolRequest{PoolID: id})
		},
	}
}

func mcpIPAMTransport(d *Daemon) ipamTransport {
	call := func(t *testing.T, scope, tool string, args map[string]interface{}) mcpwire.JSONRPCResponse {
		t.Helper()
		resp := callMCPTool(t, d.mcpProvider, scope, tool, args)
		require.Nil(t, resp.Error, "%s: %+v", tool, resp.Error)
		return resp
	}
	return ipamTransport{
		name: "MCP",
		list: func(t *testing.T) []string {
			result := mcpToolResult(t, call(t, "sdn:read", "gateway_ipam_pools", nil))
			raw, err := json.Marshal(result["pools"])
			require.NoError(t, err)
			var pools []struct {
				ID string `json:"id"`
			}
			require.NoError(t, json.Unmarshal(raw, &pools))
			var ids []string
			for _, pool := range pools {
				ids = append(ids, pool.ID)
			}
			return ids
		},
		// The create tool takes no ID; the server makes one.
		create: func(t *testing.T, name string) string {
			result := mcpToolResult(t, call(t, "sdn:write", "gateway_ipam_pool_create",
				map[string]interface{}{"name": name, "cidr": apiPoolCIDR}))
			id, ok := result["id"].(string)
			require.True(t, ok, "no pool ID in %v", result)
			return id
		},
		remove: func(t *testing.T, id string) {
			call(t, "sdn:delete", "gateway_ipam_pool_delete", map[string]interface{}{"pool_id": id})
		},
	}
}

// TestNew_ServesTheConfiguredIPAMAllocator checks that every transport of a
// built daemon answers from Config.IPAMAllocator: each lists the pool the
// allocator held before, and a pool made over one is in that allocator and
// is listed by all.
func TestNew_ServesTheConfiguredIPAMAllocator(t *testing.T) {
	ctx := context.Background()
	alloc := backends.NewMemoryBackend()
	require.NoError(t, alloc.CreatePool(ctx, &ipam.Pool{
		ID: seededPoolID, Name: seededPoolID, CIDR: netip.MustParsePrefix(seededPoolCIDR),
	}))

	transports := newIPAMDaemon(t, alloc)
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			assert.Equal(t, []string{seededPoolID}, tr.list(t))

			id := tr.create(t, "api")
			pool, err := alloc.GetPool(ctx, id)
			require.NoError(t, err, "the new pool is not in the configured allocator")
			assert.Equal(t, apiPoolCIDR, pool.CIDR.String())
			for _, other := range transports {
				assert.ElementsMatch(t, []string{seededPoolID, id}, other.list(t), "listed over %s", other.name)
			}

			tr.remove(t, id)
			assert.Equal(t, []string{seededPoolID}, tr.list(t))
		})
	}
}

// TestNew_NoIPAMAllocatorServesPoolsFromMemory checks that a daemon built
// with no allocator still serves pools, and that its transports share them:
// a pool made over one is listed by all.
func TestNew_NoIPAMAllocatorServesPoolsFromMemory(t *testing.T) {
	transports := newIPAMDaemon(t, nil)
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			assert.Empty(t, tr.list(t))
			id := tr.create(t, "api")
			for _, other := range transports {
				assert.Equal(t, []string{id}, other.list(t), "listed over %s", other.name)
			}
			tr.remove(t, id)
			assert.Empty(t, tr.list(t))
		})
	}
}
