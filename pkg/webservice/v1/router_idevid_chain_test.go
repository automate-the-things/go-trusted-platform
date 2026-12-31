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
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/jwt"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// chainIDevID counts the calls that reach the IDevID service.
type chainIDevID struct {
	platformv1.UnimplementedIDevIDServiceServer
	chains, infos int
}

func (s *chainIDevID) GetIDevIDChain(context.Context, *platformv1.GetIDevIDChainRequest) (*platformv1.GetIDevIDChainResponse, error) {
	s.chains++
	return &platformv1.GetIDevIDChainResponse{}, nil
}

func (s *chainIDevID) GetIDevIDInfo(context.Context, *platformv1.GetIDevIDInfoRequest) (*platformv1.GetIDevIDInfoResponse, error) {
	s.infos++
	return &platformv1.GetIDevIDInfoResponse{}, nil
}

// idevidSessionRegistry serves the IDevID service to the session under test.
type idevidSessionRegistry struct {
	*fakeSDNGatewayRegistry
	idevid  platformv1.IDevIDServiceServer
	session jwt.TokenHandler
}

func (r *idevidSessionRegistry) JSONWebTokenHandler() jwt.TokenHandler { return r.session }

func (r *idevidSessionRegistry) IDevIDServiceServer() platformv1.IDevIDServiceServer { return r.idevid }

// anonymousScopedAuth is a scope authorizer whose caller has no login. Its
// scopes would admit the caller if the login were not checked first.
type anonymousScopedAuth struct {
	scopedSessionAuth
	anonymous anonymousAuth
}

func (a *anonymousScopedAuth) Verify(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	a.anonymous.Verify(w, r, next)
}

// The production router admits a caller to the IDevID certificate chain by the
// scope idevid:read, whatever its roles, and keeps the other IDevID routes to
// administrators. Sessions without scopes need the admin role for the chain.
func TestIDevIDRoutes_ChainNeedsScopeNotAdmin(t *testing.T) {
	session := func(roles ...string) sessionAuth {
		return sessionAuth{roles: roles, tenantID: "tenant-a"}
	}
	user, admin := session("user"), session(common.ROLE_ADMIN)
	const ok, denied, noLogin = http.StatusOK, http.StatusForbidden, http.StatusUnauthorized

	for name, tc := range map[string]struct {
		auth        jwt.TokenHandler
		chain, info int
	}{
		"reader":              {&scopedSessionAuth{sessionAuth: user, scopes: []string{"idevid:read"}}, ok, denied},
		"another scope":       {&scopedSessionAuth{sessionAuth: user, scopes: []string{"idevid:write", "tpm:read"}}, denied, denied},
		"admin":               {&scopedSessionAuth{sessionAuth: admin, scopes: []string{"idevid:read"}}, ok, ok},
		"admin without scope": {&scopedSessionAuth{sessionAuth: admin}, denied, ok},
		"no login":            {&anonymousScopedAuth{scopedSessionAuth: scopedSessionAuth{scopes: []string{"idevid:read"}}}, noLogin, noLogin},
		"legacy admin":        {&admin, ok, ok},
		"legacy user":         {&user, denied, denied},
		"legacy no login":     {&anonymousAuth{}, noLogin, noLogin},
	} {
		t.Run(name, func(t *testing.T) {
			logger := testLogger()
			writer := response.NewResponseWriter(logger, nil)
			svc := &chainIDevID{}
			mr := mux.NewRouter()
			(&Router{
				logger: logger, responseWriter: writer, router: mr,
				restHandlerRegistry: &idevidSessionRegistry{
					fakeSDNGatewayRegistry: &fakeSDNGatewayRegistry{writer: writer},
					idevid:                 svc,
					session:                tc.auth,
				},
				serviceRegistry: NewServiceRegistry(logger, writer),
			}).idevidRoutes()

			check := func(path string, want int, calls *int) {
				rec := httptest.NewRecorder()
				mr.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, http.NoBody))
				assert.Equal(t, want, rec.Code, "%s: %s", path, rec.Body.String())
				if want == http.StatusOK {
					assert.Equal(t, 1, *calls, "%s", path)
					return
				}
				assert.Zero(t, *calls, "a refused %s reached the service", path)
			}
			check("/idevid/chain", tc.chain, &svc.chains)
			check("/idevid", tc.info, &svc.infos)
		})
	}
}
