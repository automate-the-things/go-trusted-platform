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

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// sdkJSVIPPath is the path the JavaScript SDK's vipUrl builds for the TCP VIP
// [2001:db8::5]:443 (sdk/javascript/src/services/gateway-service.ts):
// encodeURIComponent escapes the colons of the address.
const sdkJSVIPPath = "/sdn/gateway/lb/vips/tcp/2001%3Adb8%3A%3A5/443"

// assertSDKJSBackends checks the two backends the SDK bodies below carry: the
// first with a weight, the second without one.
func assertSDKJSBackends(t *testing.T, backends []*platformv1.VIPBackend) {
	t.Helper()
	require.Len(t, backends, 2)
	assert.Equal(t, "192.0.2.10", backends[0].GetAddress())
	assert.Equal(t, uint32(8080), backends[0].GetPort())
	assert.Equal(t, uint32(3), backends[0].GetWeight())
	assert.Equal(t, "192.0.2.11", backends[1].GetAddress())
	assert.Equal(t, uint32(8081), backends[1].GetPort())
	assert.Zero(t, backends[1].GetWeight())
}

// TestSDKJSAddVIPBody feeds the router the exact body the JavaScript SDK's
// addVIP builds: every field must reach the service.
func TestSDKJSAddVIPBody(t *testing.T) {
	var got *platformv1.AddVIPRequest
	svc := &mockLBGatewayService{
		addVIPFunc: func(_ context.Context, req *platformv1.AddVIPRequest) (*platformv1.AddVIPResponse, error) {
			got = req
			return &platformv1.AddVIPResponse{Vip: testVIPStatus("198.51.100.5", 443)}, nil
		},
	}
	body := json.RawMessage(`{"address":"198.51.100.5","port":443,"protocol":"tcp","algorithm":"round_robin",` +
		`"backends":[{"address":"192.0.2.10","port":8080,"weight":3},{"address":"192.0.2.11","port":8081}]}`)

	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodPost, "/sdn/gateway/lb/vips", body)

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.NotNil(t, got, "the service was not called")
	assert.Equal(t, "198.51.100.5", got.GetVip().GetAddress())
	assert.Equal(t, uint32(443), got.GetVip().GetPort())
	assert.Equal(t, "tcp", got.GetVip().GetProtocol())
	assert.Equal(t, "round_robin", got.GetVip().GetAlgorithm())
	assertSDKJSBackends(t, got.GetVip().GetBackends())
}

// TestSDKJSSetVIPBackendsBody feeds the router the exact path and body the
// JavaScript SDK's setVIPBackends builds.
func TestSDKJSSetVIPBackendsBody(t *testing.T) {
	var got *platformv1.SetVIPBackendsRequest
	svc := &mockLBGatewayService{
		setBackendsFunc: func(_ context.Context, req *platformv1.SetVIPBackendsRequest) (*platformv1.SetVIPBackendsResponse, error) {
			got = req
			return &platformv1.SetVIPBackendsResponse{Vip: testVIPStatus("2001:db8::5", 443)}, nil
		},
	}
	body := json.RawMessage(`{"backends":[{"address":"192.0.2.10","port":8080,"weight":3},{"address":"192.0.2.11","port":8081}]}`)

	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodPut, sdkJSVIPPath+"/backends", body)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotNil(t, got, "the service was not called")
	assert.Equal(t, "tcp", got.GetProtocol())
	assert.Equal(t, "2001:db8::5", got.GetAddress())
	assert.Equal(t, uint32(443), got.GetPort())
	assertSDKJSBackends(t, got.GetBackends())
}

// TestSDKJSGetVIPEscapedIPv6Path sends the escaped path of an IPv6 VIP: the
// router must hand the service the address with its colons.
func TestSDKJSGetVIPEscapedIPv6Path(t *testing.T) {
	var got *platformv1.GetVIPRequest
	svc := &mockLBGatewayService{
		getVIPFunc: func(_ context.Context, req *platformv1.GetVIPRequest) (*platformv1.GetVIPResponse, error) {
			got = req
			return &platformv1.GetVIPResponse{Vip: testVIPStatus("2001:db8::5", 443)}, nil
		},
	}

	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, sdkJSVIPPath, nil)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotNil(t, got, "the service was not called")
	assert.Equal(t, "tcp", got.GetProtocol())
	assert.Equal(t, "2001:db8::5", got.GetAddress())
	assert.Equal(t, uint32(443), got.GetPort())
	assert.Equal(t, "2001:db8::5", decodeVIP(t, rec).Address)
}

// TestSDKJSPerfFlowsBody feeds the router the exact bodies the JavaScript
// SDK's getPerfFlows builds: every field, a part of them, and the empty object
// it sends when the caller gives nothing.
func TestSDKJSPerfFlowsBody(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		count  uint32
		batch  bool
		bridge string
	}{
		{name: "every field", body: `{"count":5000,"batch":true,"bridge":"br-example"}`, count: 5000, batch: true, bridge: "br-example"},
		{name: "one field", body: `{"batch":false}`},
		{name: "nothing", body: `{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got *platformv1.GetPerfFlowsRequest
			svc := &mockPerfFlowsService{
				flowsFunc: func(_ context.Context, req *platformv1.GetPerfFlowsRequest) (*platformv1.GetPerfFlowsResponse, error) {
					got = req
					return &platformv1.GetPerfFlowsResponse{Installed: 1000}, nil
				},
			}

			rec := postPerfFlows(t, svc, tc.body)

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.NotNil(t, got, "the service was not called")
			assert.Equal(t, int64(1), svc.calls.Load())
			assert.Equal(t, tc.count, got.GetCount())
			assert.Equal(t, tc.batch, got.GetBatch())
			assert.Equal(t, tc.bridge, got.GetBridge())
		})
	}
}
