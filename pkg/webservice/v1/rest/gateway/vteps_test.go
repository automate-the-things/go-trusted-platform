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
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakeVTEPService answers the two admitted-VTEP RPCs and keeps the last
// request it was sent.
type fakeVTEPService struct {
	platformv1.UnimplementedGatewayServiceServer
	vteps   []*platformv1.GatewayAdmittedVTEP
	err     error
	lastReq proto.Message
}

func (s *fakeVTEPService) ListGatewayAdmittedVTEPs(_ context.Context, req *platformv1.ListGatewayAdmittedVTEPsRequest) (*platformv1.ListGatewayAdmittedVTEPsResponse, error) {
	s.lastReq = req
	if s.err != nil {
		return nil, s.err
	}
	return &platformv1.ListGatewayAdmittedVTEPsResponse{Vteps: s.vteps}, nil
}

func (s *fakeVTEPService) GetGatewayAdmittedVTEP(_ context.Context, req *platformv1.GetGatewayAdmittedVTEPRequest) (*platformv1.GetGatewayAdmittedVTEPResponse, error) {
	s.lastReq = req
	if s.err != nil {
		return nil, s.err
	}
	for _, v := range s.vteps {
		if v.GetVtep() == req.GetVtep() {
			return &platformv1.GetGatewayAdmittedVTEPResponse{Vtep: v}, nil
		}
	}
	return nil, status.Error(codes.NotFound, "not admitted")
}

func newVTEPTestRouter(svc platformv1.GatewayServiceServer) *mux.Router {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	r := NewVTEPRouter(logger, svc, response.NewResponseWriter(logger, nil))
	admitOperators(r)
	mr := mux.NewRouter()
	r.RegisterRoutes(mr)
	return mr
}

func testAdmittedVTEP(address string) *platformv1.GatewayAdmittedVTEP {
	return &platformv1.GatewayAdmittedVTEP{
		Vtep:           address,
		DeviceId:       42,
		HostId:         "host-a",
		Serial:         "SER-1",
		Hostname:       "node-a",
		AllocationId:   "alloc-1",
		BaselineSource: "golden",
		ProfileId:      7,
		VerdictAt:      timestamppb.New(time.Date(2026, 12, 2, 9, 30, 0, 0, time.UTC)),
	}
}

func TestVTEPRouter_WithoutAGuardRefusesEveryRoute(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := &fakeVTEPService{}
	assertRefusesWithoutAGuard(t, func() operatorRouter {
		return NewVTEPRouter(logger, svc, response.NewResponseWriter(logger, nil))
	}, 2)
	assert.Nil(t, svc.lastReq, "a refused request reached the service")
}

func TestVTEPRouter_List(t *testing.T) {
	svc := &fakeVTEPService{vteps: []*platformv1.GatewayAdmittedVTEP{
		testAdmittedVTEP("198.18.0.9"), testAdmittedVTEP("2001:db8::9"),
	}}
	for path, wantGateway := range map[string]string{
		"/sdn/gateway/overlay/vteps?gateway_id=gw-a": "gw-a",
		"/sdn/gateway/overlay/vteps":                 "",
	} {
		t.Run(path, func(t *testing.T) {
			rec := serveGateway(t, newVTEPTestRouter(svc), http.MethodGet, path, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			want := &platformv1.ListGatewayAdmittedVTEPsRequest{GatewayId: wantGateway}
			assert.Truef(t, proto.Equal(want, svc.lastReq), "forwarded %v, want %v", svc.lastReq, want)

			env := decodeIPAMEnvelope(t, rec)
			assert.True(t, env.Success)
			got := &platformv1.ListGatewayAdmittedVTEPsResponse{}
			require.NoError(t, protojson.Unmarshal(env.Payload, got))
			require.Len(t, got.GetVteps(), len(svc.vteps))
			for i, v := range svc.vteps {
				assert.Truef(t, proto.Equal(v, got.GetVteps()[i]), "vtep %d = %v, want %v", i, got.GetVteps()[i], v)
			}
		})
	}
}

// TestVTEPRouter_ListEmpty: a gateway that admitted no VTEP answers an empty
// array, not a missing field.
func TestVTEPRouter_ListEmpty(t *testing.T) {
	rec := serveGateway(t, newVTEPTestRouter(&fakeVTEPService{}), http.MethodGet, "/sdn/gateway/overlay/vteps?gateway_id=gw-a", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"vteps":[]}`, string(decodeIPAMEnvelope(t, rec).Payload))
}

func TestVTEPRouter_Get(t *testing.T) {
	svc := &fakeVTEPService{vteps: []*platformv1.GatewayAdmittedVTEP{
		testAdmittedVTEP("198.18.0.9"), testAdmittedVTEP("2001:db8::9"),
	}}
	for _, tc := range []struct{ name, sent, want string }{
		{"IPv4", "198.18.0.9", "198.18.0.9"},
		{"IPv4 mapped into IPv6", "::ffff:198.18.0.9", "198.18.0.9"},
		{"IPv6", "2001:db8::9", "2001:db8::9"},
		{"IPv6 written in full", "2001:0DB8:0:0:0:0:0:9", "2001:db8::9"},
		{"IPv6 escaped", "2001%3Adb8%3A%3A9", "2001:db8::9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := serveGateway(t, newVTEPTestRouter(svc), http.MethodGet,
				"/sdn/gateway/overlay/vteps/"+tc.sent+"?gateway_id=gw-a", nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			want := &platformv1.GetGatewayAdmittedVTEPRequest{GatewayId: "gw-a", Vtep: tc.want}
			assert.Truef(t, proto.Equal(want, svc.lastReq), "forwarded %v, want %v", svc.lastReq, want)

			got := &platformv1.GetGatewayAdmittedVTEPResponse{}
			require.NoError(t, protojson.Unmarshal(decodeIPAMEnvelope(t, rec).Payload, got))
			assert.Truef(t, proto.Equal(testAdmittedVTEP(tc.want), got.GetVtep()), "vtep = %v", got.GetVtep())
		})
	}
}

// TestVTEPRouter_IdentifiersAreStrings: a device or profile id above 2^53
// loses digits as a JSON number, so both routes send it as a string.
func TestVTEPRouter_IdentifiersAreStrings(t *testing.T) {
	vtep := testAdmittedVTEP("198.18.0.9")
	vtep.DeviceId = 1<<53 + 1
	vtep.ProfileId = 1<<63 + 1
	router := newVTEPTestRouter(&fakeVTEPService{vteps: []*platformv1.GatewayAdmittedVTEP{vtep}})

	var list struct {
		Vteps []map[string]any `json:"vteps"`
	}
	rec := serveGateway(t, router, http.MethodGet, "/sdn/gateway/overlay/vteps?gateway_id=gw-a", nil)
	require.NoError(t, json.Unmarshal(decodeIPAMEnvelope(t, rec).Payload, &list))
	require.Len(t, list.Vteps, 1)

	var one struct {
		Vtep map[string]any `json:"vtep"`
	}
	rec = serveGateway(t, router, http.MethodGet, "/sdn/gateway/overlay/vteps/198.18.0.9?gateway_id=gw-a", nil)
	require.NoError(t, json.Unmarshal(decodeIPAMEnvelope(t, rec).Payload, &one))

	for route, got := range map[string]map[string]any{"list": list.Vteps[0], "get": one.Vtep} {
		assert.Equal(t, "9007199254740993", got["deviceId"], route)
		assert.Equal(t, "9223372036854775809", got["profileId"], route)
	}
}

func TestVTEPRouter_InvalidAddressRefused(t *testing.T) {
	for _, address := range []string{"node-a", "198.18.0", "198.18.0.256", "198.18.0.0%2F24", "fe80::1%25eth0", "%20"} {
		t.Run(address, func(t *testing.T) {
			svc := &fakeVTEPService{}
			rec := serveGateway(t, newVTEPTestRouter(svc), http.MethodGet,
				"/sdn/gateway/overlay/vteps/"+address+"?gateway_id=gw-a", nil)
			if address == "198.18.0.0%2F24" {
				// The path unescapes to one more segment, which no route has.
				assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			} else {
				assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			}
			assert.Nil(t, svc.lastReq, "a refused address reached the service")
		})
	}
}

// TestVTEPRouter_MalformedQueryRefused: a gateway_id that does not unescape
// must not read this node's gateway instead of the one the caller meant.
func TestVTEPRouter_MalformedQueryRefused(t *testing.T) {
	for _, path := range []string{"/sdn/gateway/overlay/vteps", "/sdn/gateway/overlay/vteps/198.18.0.9"} {
		t.Run(path, func(t *testing.T) {
			svc := &fakeVTEPService{vteps: []*platformv1.GatewayAdmittedVTEP{testAdmittedVTEP("198.18.0.9")}}
			rec := serveGateway(t, newVTEPTestRouter(svc), http.MethodGet, path+"?gateway_id=%zz", nil)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Nil(t, svc.lastReq, "a refused query reached the service")
		})
	}
}

// vtepNotConfigured is the status the daemon answers for a service this node
// or the named gateway lacks.
func vtepNotConfigured(t *testing.T, service string) error {
	t.Helper()
	st, err := status.New(codes.Unavailable, service+" not configured").WithDetails(&errdetails.ErrorInfo{
		Reason:   response.ReasonServiceNotConfigured,
		Domain:   response.ErrorInfoDomain,
		Metadata: map[string]string{"service": service},
	})
	require.NoError(t, err)
	return st.Err()
}

func TestVTEPRouter_Errors(t *testing.T) {
	for _, tc := range []struct {
		name string
		svc  platformv1.GatewayServiceServer
		want int
		// notConfigured: the body carries SERVICE_NOT_CONFIGURED.
		notConfigured bool
	}{
		{"address or gateway not known", &fakeVTEPService{err: status.Error(codes.NotFound, "no gateway named gw-a has reported")}, http.StatusNotFound, false},
		{"no overlay section", &fakeVTEPService{err: vtepNotConfigured(t, "gateway overlay")}, http.StatusServiceUnavailable, true},
		{"no store", &fakeVTEPService{err: vtepNotConfigured(t, "gateway")}, http.StatusServiceUnavailable, true},
		{"no server", nil, http.StatusServiceUnavailable, true},
		{"store failure", &fakeVTEPService{err: status.Error(codes.Internal, "read failed")}, http.StatusInternalServerError, false},
	} {
		for _, path := range []string{"/sdn/gateway/overlay/vteps", "/sdn/gateway/overlay/vteps/198.18.0.9"} {
			t.Run(tc.name+" "+path, func(t *testing.T) {
				rec := serveGateway(t, newVTEPTestRouter(tc.svc), http.MethodGet, path+"?gateway_id=gw-a", nil)
				assert.Equal(t, tc.want, rec.Code, rec.Body.String())
				if tc.notConfigured {
					assert.Contains(t, rec.Body.String(), response.ReasonServiceNotConfigured)
				} else {
					assert.NotContains(t, rec.Body.String(), response.ReasonServiceNotConfigured)
				}
			})
		}
	}

	t.Run("address not in the report", func(t *testing.T) {
		svc := &fakeVTEPService{vteps: []*platformv1.GatewayAdmittedVTEP{testAdmittedVTEP("198.18.0.9")}}
		rec := serveGateway(t, newVTEPTestRouter(svc), http.MethodGet, "/sdn/gateway/overlay/vteps/198.18.0.10?gateway_id=gw-a", nil)
		assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	})
}
