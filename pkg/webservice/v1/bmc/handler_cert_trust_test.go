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

package bmc

import (
	"context"
	"errors"
	"net/http"
	"testing"

	bmcpkg "github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// TestReplaceWebCertificate_TrustErrors checks that the web certificate
// replace refusals of the BMC service reach REST callers as their own status
// codes, not as a 500: a bad leaf is the caller's input (400), a profile with
// no trust transition is a precondition the caller cannot meet by retrying
// (409), and a failed pin, TLSA or enrollment stage is an upstream failure
// (502).
func TestReplaceWebCertificate_TrustErrors(t *testing.T) {
	pick := func(h RestHandler) http.HandlerFunc { return h.ReplaceWebCertificate }
	const body = `{"cert_pem":"CERT","key_pem":"KEY"}`

	cases := []struct {
		name string
		err  error
		want int
	}{
		{"invalid_pem", bmcpkg.ErrInvalidCertificatePEM{Reason: "no CERTIFICATE block"}, http.StatusBadRequest},
		{"no_transition", bmcpkg.ErrCertTrustTransitionUnavailable{ProfileID: 9}, http.StatusConflict},
		{"before_stage", bmcpkg.ErrCertTrustTransition{ProfileID: 9, Stage: bmcpkg.CertTrustStageBefore, Cause: errors.New("tlsa publish")}, http.StatusBadGateway},
		{"after_stage", bmcpkg.ErrCertTrustTransition{ProfileID: 9, Stage: bmcpkg.CertTrustStageAfter, Cause: errors.New("pin")}, http.StatusBadGateway},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &mockBMCService{replaceWebCertFn: func(context.Context, uint64, []byte, []byte) error {
				return tc.err
			}}
			rw := serveBMC(t, svc, http.MethodPut, "/bmc/{profileID}/cert", "/bmc/9/cert", body, pick)
			if rw.lastStatus != tc.want {
				t.Fatalf("status = %d, want %d", rw.lastStatus, tc.want)
			}
		})
	}
}
