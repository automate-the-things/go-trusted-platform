package rest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
)

func authFactorErrorMessage(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var errResp ErrorResponse
	decodeResponse(t, rec.Body, &errResp)
	return errResp.Error
}

func probeWithPeer(h *AuthFactorHandlers, peer *x509.Certificate) int {
	req := httptest.NewRequest(http.MethodHead, "/api/v1/auth/mtls/probe", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}}
	rec := httptest.NewRecorder()
	h.handleMTLSProbe(rec, req)
	return rec.Code
}

// With a CA wired the probe verifies the client leaf against the trusted
// roots; it degrades to presence-only when the pool cannot be obtained.
func TestAuthFactorAPIRest_MTLSProbeWithCA(t *testing.T) {
	testCA := newAuthTestCA(t)

	// Regression: Verify without KeyUsages checks for serverAuth and so
	// rejected every clientAuth leaf the platform CA issues.
	t.Run("clientAuth leaf chains to the trusted root", func(t *testing.T) {
		h := newHandlerWithCA(testCA)
		assert.Equal(t, http.StatusNoContent, probeWithPeer(h, testCA.signedCert))
	})

	t.Run("leaf from another issuer", func(t *testing.T) {
		h := newHandlerWithCA(testCA)
		assert.Equal(t, http.StatusUnauthorized, probeWithPeer(h, selfSignedClientCert(t, "intruder")))
	})

	t.Run("root pool unavailable", func(t *testing.T) {
		h := newHandlerWithCA(&authTestCA{rootPoolErr: errors.New("keystore sealed")})
		assert.Equal(t, http.StatusNoContent, probeWithPeer(h, selfSignedClientCert(t, "alice")))
	})
}

func TestAuthFactorAPIRest_IssueCertErrors(t *testing.T) {
	t.Run("malformed body", func(t *testing.T) {
		router := newPEPIssueRouter(newAuthTestCA(t), &fakeAuthFactorPEP{allowed: true})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/alice/factors/mtls/issue-cert", strings.NewReader(`{"csr_pem":`))
		req.Header.Set("Authorization", "Bearer alice-token")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, ErrInvalidRequestBody{Reason: "unexpected EOF"}.Error(), authFactorErrorMessage(t, rec))
	})

	t.Run("CA refuses the CSR", func(t *testing.T) {
		testCA := newAuthTestCA(t)
		testCA.signErr = errors.New("profile client disabled")
		router := newPEPIssueRouter(testCA, &fakeAuthFactorPEP{allowed: true})
		body, err := json.Marshal(IssueMTLSCertRequest{CSRPEM: generateAuthTestCSRPEM(t)})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/alice/factors/mtls/issue-cert", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer alice-token")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, ErrCertIssueFailed{Reason: "profile client disabled"}.Error(), authFactorErrorMessage(t, rec))
	})
}

// The router never yields an empty {id}; the handlers are driven directly.
func TestAuthFactorAPIRest_EmptyID(t *testing.T) {
	h := newHandlerWithCA(newAuthTestCA(t))
	handlers := map[string]http.HandlerFunc{
		"issue cert":     h.handleIssueCert,
		"get mfa policy": h.handleGetMFAPolicy,
		"put mfa policy": h.handlePutMFAPolicy,
	}
	for name, handle := range handlers {
		t.Run(name, func(t *testing.T) {
			req := mux.SetURLVars(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{}`)), map[string]string{"id": ""})
			rec := httptest.NewRecorder()
			handle(rec, req)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Equal(t, ErrMissingRequiredField{Field: "id"}.Error(), authFactorErrorMessage(t, rec))
		})
	}
}

func TestAuthFactorAPIRest_CallerAuthorized(t *testing.T) {
	alice := &AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"user"}}
	cases := []struct {
		name      string
		pep       *stubAuthFactorPEP // nil: no PEP wired
		principal *AuthFactorPrincipal
		subject   *pkix.Name // client certificate subject, nil: no certificate
		want      bool
	}{
		{"PEP allows", &stubAuthFactorPEP{allowed: true}, alice, nil, true},
		{"PEP allows, any certificate", &stubAuthFactorPEP{allowed: true}, alice, &pkix.Name{CommonName: "bob"}, true},
		{"PEP denies", &stubAuthFactorPEP{allowed: false}, alice, nil, false},
		{"PEP error", &stubAuthFactorPEP{allowed: true, err: errors.New("iam unavailable")}, alice, nil, false},
		{"PEP nil response", &stubAuthFactorPEP{nilResponse: true}, alice, nil, false},
		{"no PEP", nil, alice, nil, false},
		{"no principal", &stubAuthFactorPEP{allowed: true}, nil, nil, false},
		{"no principal, no certificate", nil, nil, nil, false},
		{"admin common name grants nothing", &stubAuthFactorPEP{allowed: false}, alice, &pkix.Name{CommonName: "admin"}, false},
		{"admin common name without principal", &stubAuthFactorPEP{allowed: true}, nil, &pkix.Name{CommonName: "admin"}, false},
		{"admin-prefixed common name grants nothing", nil, nil, &pkix.Name{CommonName: "admin-ops"}, false},
		{"user id common name grants nothing", &stubAuthFactorPEP{allowed: false}, alice, &pkix.Name{CommonName: "alice"}, false},
		{"user id common name without PEP", nil, alice, &pkix.Name{CommonName: "alice"}, false},
		{"admin organizational unit grants nothing", &stubAuthFactorPEP{allowed: false}, alice, &pkix.Name{CommonName: "carol", OrganizationalUnit: []string{"eng", "ADMIN"}}, false},
		{"admin organizational unit without principal", &stubAuthFactorPEP{allowed: true}, nil, &pkix.Name{CommonName: "carol", OrganizationalUnit: []string{"ADMIN"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := NewAuthFactorHandlers(nil, nil)
			var pep AuthFactorPEP
			if tc.pep != nil {
				pep = tc.pep
			}
			h.SetAuthorization(pep, func(*http.Request) (AuthFactorPrincipal, bool) {
				if tc.principal == nil {
					return AuthFactorPrincipal{}, false
				}
				return *tc.principal, true
			})
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			if tc.subject != nil {
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: *tc.subject}}}
			}
			got, ok := h.callerAuthorized(req, "alice")
			assert.Equal(t, tc.want, ok)
			if ok {
				assert.Equal(t, *tc.principal, got, "the principal the PEP allowed is returned")
			}
			if tc.pep != nil && tc.principal != nil {
				assert.Equal(t, map[string]interface{}{"target_user_id": "alice", "target_tenant_id": tc.principal.TenantID},
					tc.pep.last.Context, "the decision names the target account and tenant")
				require.NotNil(t, tc.pep.last, "the PEP is asked")
				assert.Equal(t, tc.principal.Subject, tc.pep.last.Subject.ID)
				assert.Equal(t, tc.principal.TenantID, tc.pep.last.Subject.TenantID)
				assert.Equal(t, tc.principal.Roles, tc.pep.last.Subject.Roles)
				assert.Equal(t, tc.principal.TenantID, tc.pep.last.TenantID)
				assert.Equal(t, AuthFactorEnrollAction, tc.pep.last.Action)
				assert.Equal(t, AuthFactorResource, tc.pep.last.Resource)
			}
			if tc.pep != nil && tc.principal == nil {
				assert.Nil(t, tc.pep.last, "no principal: the PEP is not asked")
			}
		})
	}
}

// TestAuthFactorAPIRest_IssueCertRefusedWithoutPEPGrant drives the route:
// a request whose client certificate names the user or an admin is refused
// with 403 unless the PEP allows the principal.
func TestAuthFactorAPIRest_IssueCertRefusedWithoutPEPGrant(t *testing.T) {
	for _, subject := range []pkix.Name{
		{CommonName: "admin"},
		{CommonName: "alice"},
		{CommonName: "carol", OrganizationalUnit: []string{"ADMIN"}},
	} {
		t.Run(subject.CommonName, func(t *testing.T) {
			h := newHandlerWithCA(newAuthTestCA(t))
			h.SetAuthorization(&stubAuthFactorPEP{allowed: false}, func(*http.Request) (AuthFactorPrincipal, bool) {
				return AuthFactorPrincipal{Subject: "alice", TenantID: "t1"}, true
			})
			router := mux.NewRouter()
			h.RegisterRoutes(router)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/users/alice/factors/mtls/issue-cert", strings.NewReader(`{}`))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: subject}}}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusForbidden, rec.Code)
		})
	}
}

// stubAuthFactorPEP is an AuthFactorPEP that answers every Check with
// allowed (or err) and records the last request.
type stubAuthFactorPEP struct {
	allowed     bool
	err         error
	nilResponse bool
	last        *sdkiam.CheckRequest
}

func (s *stubAuthFactorPEP) Check(_ context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
	s.last = req
	if s.err != nil {
		return nil, s.err
	}
	if s.nilResponse {
		return nil, nil
	}
	return &sdkiam.CheckResponse{Allowed: s.allowed}, nil
}

// allowAuthFactorIssuance wires h with a PEP that allows and a resolver
// that returns principal alice, for tests of what issuance does once it
// is authorized.
func allowAuthFactorIssuance(h *AuthFactorHandlers) *AuthFactorHandlers {
	h.SetAuthorization(&stubAuthFactorPEP{allowed: true}, func(*http.Request) (AuthFactorPrincipal, bool) {
		return AuthFactorPrincipal{Subject: "alice", TenantID: "tenant-a"}, true
	})
	// Issuance also looks the target account up in the principal's tenant.
	return h.WithUsers(newTenantAUsers())
}

func TestAuthFactorAPIRest_NewWiresCA(t *testing.T) {
	// Only the wiring is under test; no CA method is called.
	var ca quicbaasca.CACertificateAuthority = struct {
		quicbaasca.CACertificateAuthority
	}{}
	assert.Equal(t, ca, NewAuthFactorHandlers(ca, nil).ca)
	assert.Nil(t, NewAuthFactorHandlers(nil, nil).ca, "a nil CA leaves the interface nil, not a typed nil")
}

func TestAuthFactorAPIRest_LookupCacheExpiry(t *testing.T) {
	h := NewAuthFactorHandlers(nil, nil)
	fresh := AAGUIDLookupResponse{AAGUID: "fresh"}
	h.cache["fresh"] = aaguidEntry{resp: fresh, cachedAt: time.Now()}
	h.cache["stale"] = aaguidEntry{resp: AAGUIDLookupResponse{AAGUID: "stale"}, cachedAt: time.Now().Add(-aaguidCacheTTL - time.Minute)}

	got, ok := h.lookupCache("fresh")
	assert.True(t, ok)
	assert.Equal(t, fresh, got)

	got, ok = h.lookupCache("stale")
	assert.False(t, ok, "an entry older than the TTL is a miss")
	assert.Equal(t, AAGUIDLookupResponse{}, got)
}

func TestAuthFactorAPIRest_ErrorMessages(t *testing.T) {
	assert.Equal(t, "mTLS client certificate required", ErrMTLSClientCertRequired{}.Error())
	assert.Equal(t, "mTLS certificate validation failed: expired", ErrMTLSCertValidationFailed{Reason: "expired"}.Error())
	assert.Equal(t, "certificate issuance failed: denied", ErrCertIssueFailed{Reason: "denied"}.Error())
}

func TestAuthFactorAPIRest_WriteJSONEncodeFailure(t *testing.T) {
	h := NewAuthFactorHandlers(nil, nil)
	rec := httptest.NewRecorder()

	h.writeJSON(rec, http.StatusOK, map[string]interface{}{"ch": make(chan int)})

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, rec.Body.String())
}
