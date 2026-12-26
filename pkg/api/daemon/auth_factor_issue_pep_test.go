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
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	quiciam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth/iamuser/iamusertest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
)

// issueCertStatus serves POST /api/v1/users/alice/factors/mtls/issue-cert
// for bearer on a REST server wired as New wires it: the auth-factor PEP is
// the decision point certificatePrincipalPEP picks for the app service, over
// the pinned embedded transport's SDK PEP. The body is malformed, so a caller
// the PEP admits gets 400 and one it refuses gets 403.
func issueCertStatus(t *testing.T, appService any, bearer string) int {
	t.Helper()
	embedded := iamusertest.NewEmbedded(t)
	pep, _ := certificatePrincipalPEP(context.Background(), appService, embedded.Client.PEP())

	config := DefaultConfig()
	service, err := NewService(config)
	require.NoError(t, err)
	server, err := NewRESTServer(config, service, slog.Default())
	require.NoError(t, err)
	server.SetAuthFactorPEP(pep)
	server.SetCAHandlers(&fakeRESTCA{}, restapi.NewScopeGuard(roleTokens{
		"operator":      {TenantID: sysTenant, Roles: []string{"admin"}, Scopes: []string{"authfactor:enroll"}},
		"viewer":        {TenantID: sysTenant, Roles: []string{"admin"}, Scopes: []string{"authfactor:enroll"}},
		"acme-operator": {TenantID: "acme", Roles: []string{"admin"}, Scopes: []string{"authfactor:enroll"}},
	}, nil, nil))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/alice/factors/mtls/issue-cert", strings.NewReader(`{"csr_pem":`))
	req.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	server.router.ServeHTTP(w, req)
	return w.Code
}

// TestIssueCert_ThePolicyEngineDecidesOverTheEmbeddedTransport: the embedded
// transport's SDK PEP cannot answer Check, so issuance asks the app's policy
// engine, which admits the operator it grants authfactor:enroll and
// refuses a caller it does not.
func TestIssueCert_ThePolicyEngineDecidesOverTheEmbeddedTransport(t *testing.T) {
	engine := quiciam.NewPolicyEngine(quiciam.PolicyEngineOptions{
		RBACAuthorizer: stubRBACAuthorizer{allowed: map[string]bool{
			"operator|" + sysTenant + "|authfactor:enroll": true,
			"acme-operator|acme|authfactor:enroll":         true,
		}},
	})
	app := stubIAMProviderService{engine: engine}

	assert.Equal(t, http.StatusBadRequest, issueCertStatus(t, app, "operator"),
		"the engine admits the operator, so the request reaches the body check")
	assert.Equal(t, http.StatusForbidden, issueCertStatus(t, app, "viewer"),
		"the engine refuses a caller without authfactor:enroll")
	assert.Equal(t, http.StatusForbidden, issueCertStatus(t, app, "acme-operator"),
		"the engine cannot bind another tenant, so that caller is refused undecided")
}

// TestIssueCert_WithoutAPolicyEngineTheEmbeddedSDKPEPFailsClosed: with no app
// policy engine the route falls back to the embedded SDK PEP, which answers
// no Check, so every caller is refused.
func TestIssueCert_WithoutAPolicyEngineTheEmbeddedSDKPEPFailsClosed(t *testing.T) {
	assert.Equal(t, http.StatusForbidden, issueCertStatus(t, stubPlainService{}, "operator"))
}

// TestIssueCert_AClientCertificatePrincipalEnrolls: authfactor:enroll is a
// scope only this REST route names. A client certificate whose IAM principal
// the policy decision point grants it passes the mounted scope guard; one it
// does not is refused.
func TestIssueCert_AClientCertificatePrincipalEnrolls(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	leaf := leafOf(t, bundle.ClientCert)
	tenant := leaf.Subject.OrganizationalUnit[0]
	for name, tc := range map[string]struct {
		role string
		want int
	}{
		"granted":     {role: "enroller", want: http.StatusBadRequest}, // past the guard, at the body check
		"not granted": {role: "reader", want: http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			embedded := iamusertest.NewEmbedded(t)
			embedded.AddRole(t, tenant, tc.role)
			embedded.AddUser(t, tenant, "client@example.com", leaf.Subject.CommonName, quiciam.LifecycleActive, tc.role)
			pep := &mockSDKPEPClient{checkFunc: func(_ context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
				granted := slices.Contains(req.Subject.Roles, "enroller") && req.Resource+":"+req.Action == authFactorEnrollScope
				return &sdkiam.CheckResponse{Allowed: granted}, nil
			}}
			principals, err := newIAMCertificatePrincipals(embedded.Client.User(), embedded.Client.Role(), pep)
			require.NoError(t, err)

			config := DefaultConfig()
			service, err := NewService(config)
			require.NoError(t, err)
			server, err := NewRESTServer(config, service, slog.Default())
			require.NoError(t, err)
			server.SetAuthFactorPEP(pep)
			server.SetCAHandlers(&fakeRESTCA{}, restapi.NewScopeGuard(nil,
				newTestMTLSPeerAuthenticatorWith(t, bundle.CAPool, principals), nil))

			req := httptest.NewRequest(http.MethodPost, "/api/v1/users/alice/factors/mtls/issue-cert", strings.NewReader(`{"csr_pem":`))
			req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, bundle.CACert}}}
			w := httptest.NewRecorder()
			server.router.ServeHTTP(w, req)
			assert.Equal(t, tc.want, w.Code, w.Body.String())
		})
	}
}
