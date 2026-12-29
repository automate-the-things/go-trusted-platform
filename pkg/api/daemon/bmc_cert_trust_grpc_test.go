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
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestBMCToGRPCError_CertTrust checks that the web certificate trust errors
// map to their own gRPC codes, as REST maps them to 400, 409 and 502, and
// not to Internal.
func TestBMCToGRPCError_CertTrust(t *testing.T) {
	svc := newTestService(&fakeBMCService{}, nil)
	connCause := bmc.ErrConnectionFailed{Address: "192.0.2.10", Cause: errors.New("connection refused")}
	cases := []struct {
		name    string
		err     error
		want    codes.Code
		wantMsg string
	}{
		{"InvalidPEM", bmc.ErrInvalidCertificatePEM{Reason: "no PEM block"}, codes.InvalidArgument, "invalid certificate PEM"},
		{"Unavailable", bmc.ErrCertTrustTransitionUnavailable{ProfileID: 9}, codes.FailedPrecondition, ""},
		{"TransitionBefore", bmc.ErrCertTrustTransition{ProfileID: 9, Stage: bmc.CertTrustStageBefore, Cause: errors.New("pin store down")}, codes.Unavailable, "aborted before the BMC was changed"},
		{"TransitionAfter", bmc.ErrCertTrustTransition{ProfileID: 9, Stage: bmc.CertTrustStageAfter, Cause: errors.New("tlsa publish failed")}, codes.Unavailable, "replaced but its trust was not moved"},
		// A caller precondition inside the stage is not an outage, as REST's 409.
		{"PreconditionBefore", bmc.ErrCertTrustTransition{ProfileID: 9, Stage: bmc.CertTrustStageBefore, Cause: refusedPrecondition{}}, codes.FailedPrecondition, "aborted before the BMC was changed: enroll each controller again"},
		{"PreconditionAfter", bmc.ErrCertTrustTransition{ProfileID: 9, Stage: bmc.CertTrustStageAfter, Cause: errors.Join(refusedPrecondition{})}, codes.FailedPrecondition, "replaced but its trust was not moved: enroll each controller again"},
		// The stage cause is itself a mapped error; the stage must win.
		{"TransitionAfterConnCause", bmc.ErrCertTrustTransition{ProfileID: 9, Stage: bmc.CertTrustStageAfter, Cause: connCause}, codes.Unavailable, "replaced but its trust was not moved"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.toGRPCError("replace_web_certificate", tc.err)
			if got := statusCode(err); got != tc.want {
				t.Fatalf("code = %v, want %v", got, tc.want)
			}
			if tc.wantMsg != "" && !strings.Contains(status.Convert(err).Message(), tc.wantMsg) {
				t.Errorf("message = %q, want it to contain %q", status.Convert(err).Message(), tc.wantMsg)
			}
		})
	}
}

// TestBMCReplaceWebCertificate_TrustRefusalCodes checks the mapping through
// the RPC: a replace refused for want of a trust transition answers
// FailedPrecondition, not Internal.
func TestBMCReplaceWebCertificate_TrustRefusalCodes(t *testing.T) {
	fake := &fakeBMCService{replaceCertErr: bmc.ErrCertTrustTransitionUnavailable{ProfileID: 4}}
	svc := newTestService(fake, nil)
	_, err := svc.ReplaceWebCertificate(context.Background(), &platformv1.BMCReplaceWebCertificateRequest{
		ProfileId: 4, CertPem: []byte("x"), KeyPem: []byte("y"),
	})
	if got := statusCode(err); got != codes.FailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
}
