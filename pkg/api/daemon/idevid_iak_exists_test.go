package daemon

import (
	"errors"
	"fmt"
	"testing"

	tpmgo "github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// typedTPM2ErrorCases pins the status a typed TPM response code maps to on
// both transports: the TPM's own code decides it, never the message text,
// and only an error with no known cause is an internal fault.
var typedTPM2ErrorCases = []struct {
	name     string
	err      error
	grpcCode codes.Code
	quicCode byte
}{
	{"NV index already defined", tpmgo.TPMRCNVDefined, codes.AlreadyExists, quicwire.StatusAlreadyExists},
	{"wrapped NV index already defined", fmt.Errorf("create IAK: %w", tpmgo.TPMRCNVDefined), codes.AlreadyExists, quicwire.StatusAlreadyExists},
	{"TPM not initialized", tpmgo.TPMRCInitialize, codes.FailedPrecondition, quicwire.StatusFailedPrecondition},
	{"NV index not written", tpmgo.TPMRCNVUninitialized, codes.FailedPrecondition, quicwire.StatusFailedPrecondition},
	{"NV index locked", tpmgo.TPMRCNVLocked, codes.FailedPrecondition, quicwire.StatusFailedPrecondition},
	{"hierarchy disabled", fmt.Errorf("create primary: %w", tpmgo.TPMRCHierarchy), codes.FailedPrecondition, quicwire.StatusFailedPrecondition},
	{"bad authorization", tpmgo.TPMRCBadAuth, codes.PermissionDenied, quicwire.StatusPermissionDenied},
	{"dictionary-attack lockout", tpmgo.TPMRCLockout, codes.Unavailable, quicwire.StatusUnavailable},
	{"TPM asks for a retry", tpmgo.TPMRCRetry, codes.Unavailable, quicwire.StatusUnavailable},
	{"object memory full", tpmgo.TPMRCObjectMemory, codes.ResourceExhausted, quicwire.StatusResourceExhausted},
	{"NV space full", tpmgo.TPMRCNVSpace, codes.ResourceExhausted, quicwire.StatusResourceExhausted},
	{"TPM failure mode", tpmgo.TPMRCFailure, codes.Internal, quicwire.StatusInternalError},
	{"no known cause", errors.New("boom"), codes.Internal, quicwire.StatusInternalError},
}

func TestIDevIDGRPCService_MapTPM2Error_TypedTPMErrors(t *testing.T) {
	svc := NewIDevIDGRPCService(logging.DefaultLogger())
	for _, tc := range typedTPM2ErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.mapTPM2Error(tc.err, "create IAK")
			require.Error(t, err)
			st, ok := status.FromError(err)
			require.True(t, ok)
			assert.Equal(t, tc.grpcCode, st.Code())
		})
	}
}

func TestQUICServiceHandler_MapTPM2Error_TypedTPMErrors(t *testing.T) {
	handler := newTestQUICServiceHandler(logging.DefaultLogger())
	for _, tc := range typedTPM2ErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := handler.mapTPM2Error(tc.err)
			require.NotNil(t, resp)
			assert.Equal(t, tc.quicCode, resp.Status)
		})
	}
}
