package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestLUKS_PCRRefusal_EveryTransport sends each bad PCR list over gRPC (which
// the Unix socket serves too), REST, QUIC and MCP: every one answers an invalid
// request with the service's message, and the backend is never reached.
func TestLUKS_PCRRefusal_EveryTransport(t *testing.T) {
	ctx := context.Background()
	for _, tc := range badLUKSPCRs {
		t.Run(tc.name, func(t *testing.T) {
			want := checkLUKSPCRs(tc.pcrs)
			if want == nil {
				t.Fatalf("checkLUKSPCRs(%v) = nil, want a refusal", tc.pcrs)
			}
			backend := &luksWireBackend{}
			provider, grpcSvc := luksTwins(backend, true)
			svc := NewLUKSService(logging.DefaultLogger(), backend, rootYes())

			_, err := grpcSvc.EnrollTPM(ctx, &platformv1.LUKSEnrollTPMRequest{
				Device: "/dev/x", ExistingPassphrase: "e", Pcrs: tc.pcrs,
			})
			if st, _ := status.FromError(err); st.Code() != codes.InvalidArgument || st.Message() != want.Error() {
				t.Errorf("gRPC: err = %v, want InvalidArgument %q", err, want)
			}

			body, err := json.Marshal(&LUKSEnrollTPMRequest{Device: "/dev/x", ExistingPassphrase: "e", PCRs: tc.pcrs})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			rest := newTestRESTServerForPhase35(t)
			mustMountS6(t, rest.SetLUKSService(svc, s6RESTGuard()))
			req := httptest.NewRequest(http.MethodPost, "/api/v1/luks/enroll/tpm", strings.NewReader(string(body)))
			req.Header.Set("Authorization", "Bearer "+s6OperatorToken)
			rec := httptest.NewRecorder()
			rest.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), want.Error()) {
				t.Errorf("REST: status=%d body=%s, want 400 with %q", rec.Code, rec.Body.String(), want)
			}

			payload, err := quicwire.EncodePayload(&quicwire.LUKSEnrollTPMReq{
				Device: "/dev/x", ExistingPassphrase: "e", PCRs: tc.pcrs,
			})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			resp := (&luksQUICHandlers{service: svc}).enrollTPM(ctx, payload)
			if resp.Status != quicwire.StatusInvalidArgument || string(resp.Payload) != want.Error() {
				t.Errorf("QUIC: status=%#x payload=%q, want InvalidArgument %q", resp.Status, resp.Payload, want)
			}

			pcrs := make([]interface{}, 0, len(tc.pcrs))
			for _, pcr := range tc.pcrs {
				pcrs = append(pcrs, float64(pcr))
			}
			_, err = provider.LUKSEnrollTPM(ctx, luksMCPTPMArgs(pcrs))
			if !errors.Is(err, ErrLUKSPCRInvalid) || status.Code(err) != codes.InvalidArgument || err.Error() != want.Error() {
				t.Errorf("MCP: err = %v (code %v), want InvalidArgument %q", err, status.Code(err), want)
			}

			if backend.tpm != nil {
				t.Errorf("backend reached with %+v", backend.tpm)
			}
		})
	}
}

// TestMCPLUKSEnrollTPM_MalformedPCRsRefused proves the MCP tool refuses a value
// it cannot read as PCR indices. Dropped or rounded, it would bind the keyslot
// to other PCRs than the caller named, or to none.
func TestMCPLUKSEnrollTPM_MalformedPCRsRefused(t *testing.T) {
	for name, pcrs := range map[string]interface{}{
		"not a list":      "7",
		"text entry":      []interface{}{"7"},
		"null entry":      []interface{}{nil},
		"fraction":        []interface{}{7.5},
		"beyond an int32": []interface{}{float64(1<<32 + 7)},
		"int beyond":      []interface{}{int64(1<<32 + 7)},
	} {
		t.Run(name, func(t *testing.T) {
			backend := &luksWireBackend{}
			provider, _ := luksTwins(backend, true)
			_, err := provider.LUKSEnrollTPM(context.Background(), luksMCPTPMArgs(pcrs))
			if !errors.Is(err, ErrLUKSPCRInvalid) || status.Code(err) != codes.InvalidArgument {
				t.Errorf("err = %v (code %v), want ErrLUKSPCRInvalid as InvalidArgument", err, status.Code(err))
			}
			if backend.tpm != nil {
				t.Errorf("backend reached with %+v", backend.tpm)
			}
		})
	}
}

func TestMCPLUKSEnrollTPM_ValidPCRsReachBackend(t *testing.T) {
	for name, tc := range map[string]struct {
		pcrs interface{}
		want []int32
	}{
		"null":    {nil, nil},
		"empty":   {[]interface{}{}, nil},
		"numbers": {[]interface{}{float64(0), int(7), int32(11), int64(23)}, []int32{0, 7, 11, 23}},
	} {
		t.Run(name, func(t *testing.T) {
			backend := &luksWireBackend{}
			provider, _ := luksTwins(backend, true)
			if _, err := provider.LUKSEnrollTPM(context.Background(), luksMCPTPMArgs(tc.pcrs)); err != nil {
				t.Fatalf("LUKSEnrollTPM: %v", err)
			}
			if backend.tpm == nil || !slices.Equal(backend.tpm.PCRs, tc.want) {
				t.Errorf("backend got %+v, want PCRs %v", backend.tpm, tc.want)
			}
		})
	}
}

func luksMCPTPMArgs(pcrs interface{}) map[string]interface{} {
	return map[string]interface{}{"device": "/dev/x", "existing_passphrase": "e", "pcrs": pcrs}
}
