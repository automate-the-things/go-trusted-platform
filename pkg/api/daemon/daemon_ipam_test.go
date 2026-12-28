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
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const (
	poolsRESTPath = "/api/v1/sdn/gateway/ipam/pools"

	// apiPoolCIDR is the range of the pools these tests create; it does not
	// overlap the plan pool's windowCIDR.
	apiPoolCIDR = "198.51.100.0/24"
)

// ipamTransport drives the pool verbs of one built daemon over one
// transport. An error carries the text that transport's caller reads.
type ipamTransport struct {
	name   string
	list   func(*testing.T) []string
	create func(*testing.T, string) string // answers the new pool's ID
	update func(*testing.T, string) error
	remove func(*testing.T, string) error
}

// newIPAMDaemon builds a daemon with New, as platformd does, that serves
// alloc, and returns the pool verbs of each transport it built. The daemon
// is never started: each call enters at the transport's own request handler.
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
		update: func(_ *testing.T, id string) error {
			_, err := d.gatewayGRPCService.UpdateIPAMPool(ctx, &platformv1.UpdateIPAMPoolRequest{
				Id: id, Name: "renamed", DefaultLeaseDurationNanos: -1, InactivityTimeoutNanos: -1,
			})
			return err
		},
		remove: func(_ *testing.T, id string) error {
			_, err := d.gatewayGRPCService.DeleteIPAMPool(ctx, &platformv1.DeleteIPAMPoolRequest{Id: id})
			return err
		},
	}
}

func restIPAMTransport(d *Daemon, token string) ipamTransport {
	// call answers the body of a 2xx reply, or the reply's `error` text,
	// which is the field the clients show.
	call := func(t *testing.T, method, path, body string) ([]byte, error) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		d.concreteRestServer.Router().ServeHTTP(rec, req)
		if rec.Code/100 == 2 {
			return rec.Body.Bytes(), nil
		}
		var refusal struct {
			Error string `json:"error"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &refusal), rec.Body.String())
		return nil, errors.New(refusal.Error)
	}
	return ipamTransport{
		name: "REST",
		list: func(t *testing.T) []string {
			body, err := call(t, http.MethodGet, poolsRESTPath, "")
			require.NoError(t, err)
			var resp rest.IPAMPoolListResponse
			require.NoError(t, json.Unmarshal(body, &resp))
			var ids []string
			for i := range resp.Pools {
				ids = append(ids, resp.Pools[i].ID)
			}
			return ids
		},
		create: func(t *testing.T, name string) string {
			_, err := call(t, http.MethodPost, poolsRESTPath, `{"id":"`+name+`","name":"`+name+`","cidr":"`+apiPoolCIDR+`"}`)
			require.NoError(t, err)
			return name
		},
		update: func(t *testing.T, id string) error {
			_, err := call(t, http.MethodPut, poolsRESTPath+"/"+id, `{"name":"renamed"}`)
			return err
		},
		remove: func(t *testing.T, id string) error {
			_, err := call(t, http.MethodDelete, poolsRESTPath+"/"+id, "")
			return err
		},
	}
}

func quicIPAMTransport(d *Daemon, token string) ipamTransport {
	// call answers the payload of an OK reply, or the reply's error text.
	call := func(t *testing.T, subOpcode byte, body any) ([]byte, error) {
		t.Helper()
		encoded, err := quicwire.EncodePayload(body)
		require.NoError(t, err)
		resp := d.quicHandler.HandleRequest(context.Background(), &quicwire.Request{
			Opcode: quicwire.OpIPAMCategory, Token: token, Payload: append([]byte{subOpcode}, encoded...),
		})
		require.NotNil(t, resp)
		if resp.Status == quicwire.StatusOK {
			return resp.Payload, nil
		}
		return nil, errors.New(string(resp.Payload))
	}
	return ipamTransport{
		name: "QUIC",
		list: func(t *testing.T) []string {
			payload, err := call(t, quicwire.OpGatewayListIPAMPools, &quicwire.GatewayListIPAMPoolsRequest{})
			require.NoError(t, err)
			var resp quicwire.GatewayListIPAMPoolsResponse
			require.NoError(t, quicwire.DecodePayload(payload, &resp))
			var ids []string
			for _, pool := range resp.Pools {
				ids = append(ids, pool.ID)
			}
			return ids
		},
		create: func(t *testing.T, name string) string {
			_, err := call(t, quicwire.OpGatewayCreateIPAMPool, &quicwire.GatewayCreateIPAMPoolRequest{ID: name, Name: name, CIDR: apiPoolCIDR})
			require.NoError(t, err)
			return name
		},
		update: func(t *testing.T, id string) error {
			_, err := call(t, quicwire.OpGatewayUpdateIPAMPool, &quicwire.GatewayUpdateIPAMPoolRequest{PoolID: id, Name: "renamed"})
			return err
		},
		remove: func(t *testing.T, id string) error {
			_, err := call(t, quicwire.OpGatewayDeleteIPAMPool, &quicwire.GatewayDeleteIPAMPoolRequest{PoolID: id})
			return err
		},
	}
}

func mcpIPAMTransport(d *Daemon) ipamTransport {
	answer := func(resp mcpwire.JSONRPCResponse) error {
		if resp.Error != nil {
			return errors.New(resp.Error.Message)
		}
		return nil
	}
	return ipamTransport{
		name: "MCP",
		list: func(t *testing.T) []string {
			result := mcpToolResult(t, callMCPTool(t, d.mcpProvider, "sdn:read", "gateway_ipam_pools", nil))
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
			result := mcpToolResult(t, callMCPTool(t, d.mcpProvider, "sdn:write", "gateway_ipam_pool_create",
				map[string]interface{}{"name": name, "cidr": apiPoolCIDR}))
			id, ok := result["id"].(string)
			require.True(t, ok, "no pool ID in %v", result)
			return id
		},
		update: func(t *testing.T, id string) error {
			return answer(callMCPTool(t, d.mcpProvider, "sdn:write", "gateway_ipam_pool_update",
				map[string]interface{}{"pool_id": id, "name": "renamed"}))
		},
		remove: func(t *testing.T, id string) error {
			return answer(callMCPTool(t, d.mcpProvider, "sdn:delete", "gateway_ipam_pool_delete",
				map[string]interface{}{"pool_id": id}))
		},
	}
}

// TestNew_ServesTheConfiguredIPAMAllocator checks that every transport of a
// built daemon answers from Config.IPAMAllocator: each lists the network
// plan's pool and refuses its update and delete, naming the reason, while a
// pool made through the API stays open to change.
func TestNew_ServesTheConfiguredIPAMAllocator(t *testing.T) {
	alloc := planPoolAllocator(t)
	for _, tr := range newIPAMDaemon(t, alloc) {
		t.Run(tr.name, func(t *testing.T) {
			assert.Equal(t, []string{planPoolID}, tr.list(t))
			assert.ErrorContains(t, tr.update(t, planPoolID), "read-only")
			assert.ErrorContains(t, tr.remove(t, planPoolID), "read-only")

			pool, err := alloc.GetPool(context.Background(), planPoolID)
			require.NoError(t, err, "the refused delete removed the pool")
			assert.Equal(t, planPoolID, pool.Name, "the refused update changed the pool")

			id := tr.create(t, "api")
			assert.ElementsMatch(t, []string{planPoolID, id}, tr.list(t))
			require.NoError(t, tr.update(t, id))
			pool, err = alloc.GetPool(context.Background(), id)
			require.NoError(t, err)
			assert.Equal(t, "renamed", pool.Name)
			require.NoError(t, tr.remove(t, id))
			assert.Equal(t, []string{planPoolID}, tr.list(t))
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
			require.NoError(t, tr.remove(t, id))
			assert.Empty(t, tr.list(t))
		})
	}
}
