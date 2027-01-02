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

package v1

import (
	"net/http"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/adminclaim"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
)

// seederScope is the one scope the administrator's certificate carries on the
// seeder's routes.
const seederScope = "device:write"

// adminCertificateSource is the part of the handler registry that supplies the
// verifier of the system administrator's client certificate. Nil means the
// deployment has no admin trust anchor and no certificate is accepted.
type adminCertificateSource interface {
	AdminCertificateVerifier() *adminclaim.CertificateVerifier
}

var _ adminCertificateSource = (*HandlerRegistry)(nil)

// AdminCertificateVerifier returns the verifier of the system administrator's
// client certificate, or nil when no admin trust anchor is configured or the
// configured one cannot be read.
func (registry *HandlerRegistry) AdminCertificateVerifier() *adminclaim.CertificateVerifier {
	params := registry.params
	if params.AdminTrustAnchorPath == "" || params.TenantID == "" {
		params.Logger.Debug("the administrator's certificate is not accepted: no admin trust anchor or tenant configured")
		return nil
	}
	anchors, err := adminclaim.LoadTrustAnchor(params.AdminTrustAnchorPath)
	if err != nil {
		params.Logger.Error(err, "the administrator's certificate is not accepted")
		return nil
	}
	return adminclaim.NewCertificateVerifier(anchors, common.AdminUsername, params.TenantID)
}

// seederGated returns the route group of the bootstrap seeder: the admin gate,
// whose authentication step also takes the system administrator's client
// certificate. The seeder runs while the control plane has no operator
// account, so that certificate is the only credential it can hold.
func (v1Router *Router) seederGated() *mux.Router {
	group := v1Router.router.NewRoute().Subrouter()
	group.Use(v1Router.seederChain()...)
	return group
}

func (v1Router *Router) seederChain() []mux.MiddlewareFunc {
	chain := v1Router.roleGate([]string{common.ROLE_ADMIN})
	source, ok := v1Router.restHandlerRegistry.(adminCertificateSource)
	if !ok || len(chain) < 2 {
		return chain
	}
	verifier := source.AdminCertificateVerifier()
	if verifier == nil {
		return chain
	}
	chain[0] = admitAdminCertificate(verifier, chain[0])
	return chain
}

// admitAdminCertificate authenticates a request whose connection carries the
// administrator's certificate as that administrator, and hands every other
// request to authenticate. A bearer token is judged as such even beside the
// certificate, so a token's limits hold.
func admitAdminCertificate(verifier *adminclaim.CertificateVerifier, authenticate mux.MiddlewareFunc) mux.MiddlewareFunc {
	return func(next http.Handler) http.Handler {
		other := authenticate(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" || verifier.VerifyConnection(r.TLS) != nil {
				other.ServeHTTP(w, r)
				return
			}
			admin := &platformtoken.AuthorizedContext{
				Subject:  verifier.AdminUsername(),
				Username: verifier.AdminUsername(),
				TenantID: verifier.TenantID(),
				Scopes:   []string{seederScope},
				Roles:    []string{common.ROLE_ADMIN},
			}
			next.ServeHTTP(w, r.WithContext(iammw.WithAuthorizedSession(r.Context(), admin)))
		})
	}
}
