// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestSDKJSAdmittedVTEPPaths sends the router the exact paths the JavaScript
// SDK's listAdmittedVTEPs and getAdmittedVTEP build
// (sdk/javascript/src/services/gateway-service.ts): encodeURIComponent escapes
// the colons of an IPv6 address and the reserved characters of a gateway id.
func TestSDKJSAdmittedVTEPPaths(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		want       proto.Message
	}{
		{
			"list", "/sdn/gateway/overlay/vteps?gateway_id=gw-a",
			&platformv1.ListGatewayAdmittedVTEPsRequest{GatewayId: "gw-a"},
		},
		{
			"list with an escaped gateway id", "/sdn/gateway/overlay/vteps?gateway_id=gw%2F1%20a%26b",
			&platformv1.ListGatewayAdmittedVTEPsRequest{GatewayId: "gw/1 a&b"},
		},
		{
			"get IPv4", "/sdn/gateway/overlay/vteps/198.18.0.9?gateway_id=gw-a",
			&platformv1.GetGatewayAdmittedVTEPRequest{GatewayId: "gw-a", Vtep: "198.18.0.9"},
		},
		{
			"get escaped IPv6", "/sdn/gateway/overlay/vteps/2001%3Adb8%3A%3A9?gateway_id=gw-a",
			&platformv1.GetGatewayAdmittedVTEPRequest{GatewayId: "gw-a", Vtep: "2001:db8::9"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &fakeVTEPService{vteps: []*platformv1.GatewayAdmittedVTEP{
				testAdmittedVTEP("198.18.0.9"), testAdmittedVTEP("2001:db8::9"),
			}}

			rec := serveGateway(t, newVTEPTestRouter(svc), http.MethodGet, tc.path, nil)

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.NotNil(t, svc.lastReq, "the service was not called")
			assert.Truef(t, proto.Equal(tc.want, svc.lastReq), "forwarded %v, want %v", svc.lastReq, tc.want)
		})
	}
}
