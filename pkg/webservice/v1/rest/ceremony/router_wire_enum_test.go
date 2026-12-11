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

package ceremony

import (
	"context"
	"net/http/httptest"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkrest "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
)

// TestCeremonyRouter_GoSDKUnspecifiedEnumsRoundTrip proves the Go SDK's REST
// adapter, which always sends authenticator_type and role and encodes the
// UNSPECIFIED value as "", reaches the service with the UNSPECIFIED value
// instead of a 400.
func TestCeremonyRouter_GoSDKUnspecifiedEnumsRoundTrip(t *testing.T) {
	server := &recordingServer{}
	srv := httptest.NewServer(mountRouter(server))
	t.Cleanup(srv.Close)

	adapter, err := sdkrest.NewWithRoundTripper(srv.URL, srv.Client().Transport, "")
	if err != nil {
		t.Fatalf("NewWithRoundTripper: %v", err)
	}
	client := platformv1.NewCeremonyServiceClient(adapter.Connection())
	ctx := context.Background()

	t.Run("claim cert begin default authenticator", func(t *testing.T) {
		if _, err := client.ClaimCertBegin(ctx, &platformv1.CeremonyClaimCertBeginRequest{
			Username: "alice",
		}); err != nil {
			t.Fatalf("ClaimCertBegin: %v", err)
		}
		got, ok := server.last.(*platformv1.CeremonyClaimCertBeginRequest)
		if !ok {
			t.Fatalf("service saw %T, want *CeremonyClaimCertBeginRequest", server.last)
		}
		if got.GetAuthenticatorType() != platformv1.CeremonyAuthenticatorType_CEREMONY_AUTHENTICATOR_TYPE_UNSPECIFIED {
			t.Errorf("AuthenticatorType = %v, want UNSPECIFIED", got.GetAuthenticatorType())
		}
		if got.GetUsername() != "alice" {
			t.Errorf("Username = %q, want alice", got.GetUsername())
		}
	})

	t.Run("sign csr default role", func(t *testing.T) {
		if _, err := client.SignCSR(ctx, &platformv1.CeremonySignCSRRequest{
			CsrPem: "CSR",
		}); err != nil {
			t.Fatalf("SignCSR: %v", err)
		}
		got, ok := server.last.(*platformv1.CeremonySignCSRRequest)
		if !ok {
			t.Fatalf("service saw %T, want *CeremonySignCSRRequest", server.last)
		}
		if got.GetRole() != platformv1.CeremonyOfficerRole_CEREMONY_OFFICER_ROLE_UNSPECIFIED {
			t.Errorf("Role = %v, want UNSPECIFIED", got.GetRole())
		}
		if got.GetCsrPem() != "CSR" {
			t.Errorf("CsrPem = %q, want CSR", got.GetCsrPem())
		}
	})
}
