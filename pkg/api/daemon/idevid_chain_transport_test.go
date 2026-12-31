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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// assertValidChain checks that resp is the valid chain of f.
func (f *chainFixture) assertValidChain(t *testing.T, resp *platformv1.GetIDevIDChainResponse) {
	t.Helper()
	require.Len(t, resp.GetCertificates(), 3)
	assert.Equal(t, f.device.Subject.CommonName, resp.GetCertificates()[0].GetSubjectCn())
	assert.Equal(t, platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_VALID, resp.GetVerdict().GetStatus())
}

func newValidChainFixture(t *testing.T) *chainFixture {
	t.Helper()
	f := newChainFixture(t)
	f.trustRoots(t, f.root)
	f.hold(t, f.device, f.device, f.intermediate, f.root)
	return f
}

// serveIDevIDChain sends GET /api/v1/idevid/chain with a bearer token to a
// daemon REST server that mounts the route behind guard.
func serveIDevIDChain(svc *IDevIDGRPCService, guard *restapi.ScopeGuard) *httptest.ResponseRecorder {
	s := &RESTServer{logger: slog.Default(), router: mux.NewRouter(), idevidService: svc}
	s.SetIDevIDChainHandler(guard)
	r := httptest.NewRequest(http.MethodGet, "/api/v1/idevid/chain", nil)
	r.Header.Set("Authorization", "Bearer token")
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, r)
	return w
}

func TestREST_IDevIDGetChain_NeedsItsScope(t *testing.T) {
	svc := newValidChainFixture(t).svc
	writer := restapi.NewScopeGuard(scopedTokenValidator{scopes: []string{"idevid:write"}}, nil, nil)
	assert.Equal(t, http.StatusForbidden, serveIDevIDChain(svc, writer).Code)
	assert.Equal(t, http.StatusUnauthorized, serveIDevIDChain(svc, restapi.NewScopeGuard(nil, nil, nil)).Code)
	assert.Equal(t, http.StatusForbidden, serveIDevIDChain(svc, nil).Code)
}

func TestREST_IDevIDGetChain(t *testing.T) {
	get := func(svc *IDevIDGRPCService) *httptest.ResponseRecorder {
		return serveIDevIDChain(svc, restapi.NewScopeGuard(scopedTokenValidator{scopes: []string{"idevid:read"}}, nil, nil))
	}

	f := newValidChainFixture(t)
	w := get(f.svc)
	require.Equal(t, http.StatusOK, w.Code)
	var resp platformv1.GetIDevIDChainResponse
	require.NoError(t, protojson.Unmarshal(w.Body.Bytes(), &resp), w.Body.String())
	f.assertValidChain(t, &resp)

	// The JavaScript SDK reads the fields and the status by these names.
	var fields struct {
		Certificates []struct {
			SubjectCn string `json:"subjectCn"`
		} `json:"certificates"`
		Verdict struct {
			Status string `json:"status"`
		} `json:"verdict"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &fields))
	require.Len(t, fields.Certificates, 3)
	assert.Equal(t, f.device.Subject.CommonName, fields.Certificates[0].SubjectCn)
	assert.Equal(t, "IDEVID_CHAIN_STATUS_VALID", fields.Verdict.Status)

	assert.Equal(t, http.StatusNotFound, get(newChainFixture(t).svc).Code)
	assert.Equal(t, http.StatusServiceUnavailable, get(nil).Code)
}

func TestQUIC_IDevIDGetChain(t *testing.T) {
	get := func(svc *IDevIDGRPCService, body ...byte) *quicwire.Response {
		h := newTestQUICServiceHandler(logging.DefaultLogger())
		if svc != nil {
			h.SetIDevIDService(svc)
		}
		return h.handleTPM2Category(context.Background(), &quicwire.Request{
			Opcode:  quicwire.OpTPM2Category,
			Payload: append([]byte{quicwire.SubOpTPM2IDevIDChain}, body...),
		})
	}

	f := newValidChainFixture(t)
	request, err := quicwire.EncodePayload(&platformv1.GetIDevIDChainRequest{})
	require.NoError(t, err)
	reply := get(f.svc, request...)
	require.Equal(t, quicwire.StatusOK, reply.Status, string(reply.Payload))
	var resp platformv1.GetIDevIDChainResponse
	require.NoError(t, quicwire.DecodePayload(reply.Payload, &resp))
	f.assertValidChain(t, &resp)

	assert.Equal(t, quicwire.StatusInvalidRequest, get(f.svc, 0xff).Status)
	assert.Equal(t, quicwire.StatusNotFound, get(newChainFixture(t).svc).Status)
	assert.Equal(t, quicwire.StatusUnavailable, get(nil).Status)
}

func TestMCP_IDevIDGetChain(t *testing.T) {
	ctx := context.Background()
	f := newValidChainFixture(t)
	for _, includePEM := range []bool{true, false} {
		reply, err := (&MCPServiceProvider{idevidService: f.svc}).IDevIDGetChain(ctx, includePEM)
		require.NoError(t, err)
		resp, ok := reply.(*platformv1.GetIDevIDChainResponse)
		require.True(t, ok)
		f.assertValidChain(t, resp)
		for _, cert := range resp.GetCertificates() {
			assert.Equal(t, includePEM, len(cert.GetPem()) > 0)
		}
	}

	_, err := (&MCPServiceProvider{idevidService: newChainFixture(t).svc}).IDevIDGetChain(ctx, true)
	assert.Equal(t, codes.NotFound, status.Code(err))
	_, err = (&MCPServiceProvider{}).IDevIDGetChain(ctx, true)
	assert.Equal(t, ErrIDevIDServiceNotConfigured{}, err)
}
