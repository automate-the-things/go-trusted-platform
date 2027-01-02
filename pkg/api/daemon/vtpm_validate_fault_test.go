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

//go:build codec_msgpack

package daemon

import (
	"context"
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const validateStorePath = "/srv/store/bundles"

// validateFaultCases are the errors of a validation that did not run. The
// bundle names hold words that a text match would take for another class.
var validateFaultCases = map[string]struct {
	id   string
	err  error
	grpc codes.Code
	quic byte
}{
	"absent": {
		id:   "invalid-1",
		err:  vtpm.ErrBundleNotFound{ID: "invalid-1"},
		grpc: codes.NotFound,
		quic: quicwire.StatusNotFound,
	},
	"manifest does not read": {
		id: "invalid-3",
		err: vtpm.ErrBundleUnreadable{
			ID:    "invalid-3",
			Cause: vtpm.ErrInvalidManifest{Reason: "open " + validateStorePath},
		},
		grpc: codes.Internal,
		quic: quicwire.StatusInternalError,
	},
	"store does not read": {
		id:   "invalid-2",
		err:  &os.PathError{Op: "open", Path: validateStorePath, Err: os.ErrPermission},
		grpc: codes.Internal,
		quic: quicwire.StatusInternalError,
	},
}

func validateStub(err error) *mockVTPMService {
	return &mockVTPMService{
		validateBundleFunc: func(context.Context, string) error { return err },
	}
}

func quicValidate(t *testing.T, service vtpm.VTPMService, id string) *quicwire.Response {
	t.Helper()
	handler, _ := createQUICTestHandler()
	handler.SetVTPMService(service)
	payload, err := quicwire.EncodePayload(&VTPMValidateBundleRequest{ID: id})
	require.NoError(t, err)
	return handler.HandleRequest(context.Background(), &quicwire.Request{
		Opcode:  quicwire.OpVTPMValidateBundle,
		Payload: payload,
	})
}

func TestValidateBundle_NotRunIsAnError(t *testing.T) {
	for name, tc := range validateFaultCases {
		service := validateStub(tc.err)

		t.Run("gRPC/"+name, func(t *testing.T) {
			server := NewVTPMServiceServer(service, slog.New(slog.DiscardHandler))
			resp, err := server.ValidateBundle(context.Background(), &platformv1.ValidateBundleRequest{Id: tc.id})
			require.Error(t, err)
			assert.Nil(t, resp)
			assert.Equal(t, tc.grpc, status.Code(err))
			assert.NotContains(t, err.Error(), validateStorePath)
		})

		t.Run("MCP/"+name, func(t *testing.T) {
			result, err := newMCPProviderWithVTPM(service).VTPMValidate(context.Background(), tc.id)
			require.Error(t, err)
			assert.Nil(t, result)
			assert.Equal(t, tc.grpc, status.Code(err))
			assert.NotContains(t, err.Error(), validateStorePath)
		})

		t.Run("QUIC/"+name, func(t *testing.T) {
			resp := quicValidate(t, service, tc.id)
			assert.Equal(t, quicwire.StatusToString(tc.quic), quicwire.StatusToString(resp.Status))
			assert.NotContains(t, string(resp.Payload), validateStorePath)
		})
	}
}

func TestValidateBundle_InvalidIsAnAnswer(t *testing.T) {
	invalid := vtpm.ErrChecksumMismatch{File: "tpm/state", Expected: "a", Actual: "b"}
	service := validateStub(invalid)

	server := NewVTPMServiceServer(service, slog.New(slog.DiscardHandler))
	grpcResp, err := server.ValidateBundle(context.Background(), &platformv1.ValidateBundleRequest{Id: "b1"})
	require.NoError(t, err)
	assert.False(t, grpcResp.GetValid())
	assert.Equal(t, []string{invalid.Error()}, grpcResp.GetErrors())

	result, err := newMCPProviderWithVTPM(service).VTPMValidate(context.Background(), "b1")
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"id": "b1", "valid": false, "errors": []string{invalid.Error()}}, result)

	quicResp := quicValidate(t, service, "b1")
	require.Equal(t, quicwire.StatusOK, quicResp.Status)
	var answer VTPMValidateBundleResponse
	require.NoError(t, quicwire.DecodePayload(quicResp.Payload, &answer))
	assert.False(t, answer.Valid)
	assert.Equal(t, []string{invalid.Error()}, answer.Errors)
}
