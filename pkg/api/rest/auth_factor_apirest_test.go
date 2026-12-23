package rest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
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
		router := registerRoutes(allowAuthFactorIssuance(newHandlerWithCA(newAuthTestCA(t))))
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/alice/factors/mtls/issue-cert", strings.NewReader(`{"csr_pem":`))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, ErrInvalidRequestBody{Reason: "unexpected EOF"}.Error(), authFactorErrorMessage(t, rec))
	})

	t.Run("CA refuses the CSR", func(t *testing.T) {
		testCA := newAuthTestCA(t)
		testCA.signErr = errors.New("profile client disabled")
		router := registerRoutes(allowAuthFactorIssuance(newHandlerWithCA(testCA)))
		body, err := json.Marshal(IssueMTLSCertRequest{CSRPEM: generateAuthTestCSRPEM(t, "alice")})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/alice/factors/mtls/issue-cert", bytes.NewReader(body))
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
			_, got := h.callerAuthorized(req, "alice")
			assert.Equal(t, tc.want, got)
			if tc.pep != nil && tc.principal != nil {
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

// rolePEP is an AuthFactorPEP that allows a subject holding one of the
// roles that carry authfactor:enroll (go-qrdb's user, admin and so) and
// records every request it is asked.
type rolePEP struct {
	asked []*sdkiam.CheckRequest
}

func (p *rolePEP) Check(_ context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
	p.asked = append(p.asked, req)
	for _, role := range req.Subject.Roles {
		switch role {
		case "user", "admin", "so":
			return &sdkiam.CheckResponse{Allowed: true}, nil
		}
	}
	return &sdkiam.CheckResponse{Allowed: false}, nil
}

// TestAuthFactorAPIRest_IssueCertEnrollGrant drives the issuance route
// (row authfactor-enroll-grant): a principal with a role carrying
// authfactor:enroll is allowed, one without it refused, and a caller that
// holds it through user alone is refused for any user id but its own.
func TestAuthFactorAPIRest_IssueCertEnrollGrant(t *testing.T) {
	cases := []struct {
		name      string
		subject   string
		roles     []string
		target    string
		want      int
		wantRoles []string // roles the PEP is asked with; nil: not asked
	}{
		{"user enrolls itself", "alice", []string{"user"}, "alice", http.StatusCreated, []string{"user"}},
		{"user alone refused for another user", "alice", []string{"user"}, "bob", http.StatusForbidden, nil},
		{"user with empty role refused for another user", "alice", []string{"user", ""}, "bob", http.StatusForbidden, nil},
		{"user and a non-carrying role refused for another user", "alice", []string{"user", "viewer"}, "bob", http.StatusForbidden, []string{"viewer"}},
		{"admin enrolls another user", "carol", []string{"admin"}, "bob", http.StatusCreated, []string{"admin"}},
		{"admin also user enrolls another user", "carol", []string{"user", "admin"}, "bob", http.StatusCreated, []string{"admin"}},
		{"so enrolls another user", "sam", []string{"so"}, "bob", http.StatusCreated, []string{"so"}},
		{"no carrying role refused for itself", "dave", []string{"viewer"}, "dave", http.StatusForbidden, []string{"viewer"}},
		{"no role refused for itself", "dave", nil, "dave", http.StatusForbidden, nil},
		{"no role refused for another user", "dave", nil, "bob", http.StatusForbidden, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pep := &rolePEP{}
			h := newHandlerWithCA(newAuthTestCA(t))
			h.SetAuthorization(pep, func(*http.Request) (AuthFactorPrincipal, bool) {
				return AuthFactorPrincipal{Subject: tc.subject, TenantID: "t1", Roles: tc.roles}, true
			})
			h.SetDirectory(newAuthTestDirectory())
			body, err := json.Marshal(IssueMTLSCertRequest{CSRPEM: generateAuthTestCSRPEM(t, tc.target)})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/users/"+tc.target+"/factors/mtls/issue-cert", bytes.NewReader(body))
			rec := httptest.NewRecorder()
			registerRoutes(h).ServeHTTP(rec, req)

			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.want == http.StatusForbidden {
				assert.Equal(t, ErrForbiddenUserID{}.Error(), authFactorErrorMessage(t, rec))
			}
			if tc.wantRoles == nil && tc.subject != tc.target {
				assert.Empty(t, pep.asked, "no role but user for another user: the PEP is not asked")
				return
			}
			if tc.wantRoles != nil {
				require.Len(t, pep.asked, 1)
				assert.Equal(t, tc.wantRoles, pep.asked[0].Subject.Roles)
				assert.Equal(t, tc.subject, pep.asked[0].Subject.ID)
				assert.Equal(t, "t1", pep.asked[0].TenantID)
			}
		})
	}
}

func TestAuthFactorAPIRest_CallerAuthorizedEmptyUserID(t *testing.T) {
	pep := &stubAuthFactorPEP{allowed: true}
	h := NewAuthFactorHandlers(nil, nil)
	h.SetAuthorization(pep, func(*http.Request) (AuthFactorPrincipal, bool) {
		return AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"admin"}}, true
	})
	_, got := h.callerAuthorized(httptest.NewRequest(http.MethodPost, "/", nil), "")
	assert.False(t, got)
	assert.Nil(t, pep.last, "an empty user id: the PEP is not asked")
}

func TestAuthFactorAPIRest_WithoutRole(t *testing.T) {
	roles := []string{"user", "", "admin", "user", "so"}
	assert.Equal(t, []string{"admin", "so"}, withoutRole(roles, "user"))
	assert.Equal(t, []string{"user", "", "admin", "user", "so"}, roles, "the input is not changed")
	assert.Empty(t, withoutRole(nil, "user"))
}

// allowAuthFactorIssuance wires h with a PEP that allows, a resolver that
// returns principal alice of tenant t1 with role admin and the directory of
// newAuthTestDirectory, for tests of what issuance does once it is
// authorized, for any user id of t1.
func allowAuthFactorIssuance(h *AuthFactorHandlers) *AuthFactorHandlers {
	h.SetAuthorization(&stubAuthFactorPEP{allowed: true}, func(*http.Request) (AuthFactorPrincipal, bool) {
		return AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"admin"}}, true
	})
	h.SetDirectory(newAuthTestDirectory())
	return h
}

// stubAuthFactorDirectory is an AuthFactorDirectory over fixed users and
// roles. GetUser returns a held user whatever tenant is asked (the handler
// checks the tenant) and an SDK not-found error for any other id; ListRoles
// serves roles in pages of pageSize (all at once when 0).
type stubAuthFactorDirectory struct {
	users       map[string]sdkiam.User
	roles       []sdkiam.Role
	pageSize    int
	userErr     error
	roleErr     error
	repeatToken bool // every page answers the same next-page token
	// cutAt, when set, answers only the first cutAt roles with no token,
	// no HasMore and no total, as the pinned embedded role list does.
	cutAt int
	// totalCount is answered as the pagination total when set.
	totalCount  int
	pageSizes   []int // the page size each listing request asked for
	userLookups int
	roleTenants []string
}

func (d *stubAuthFactorDirectory) GetUser(_ context.Context, _, userID string) (*sdkiam.User, error) {
	d.userLookups++
	if d.userErr != nil {
		return nil, d.userErr
	}
	u, ok := d.users[userID]
	if !ok {
		return nil, sdkerrors.NewNotFound("GetUser", "no user "+userID)
	}
	return &u, nil
}

func (d *stubAuthFactorDirectory) ListRoles(_ context.Context, tenantID string, req *sdkiam.ListRolesRequest) (*sdkiam.ListRolesResponse, error) {
	d.roleTenants = append(d.roleTenants, tenantID)
	d.pageSizes = append(d.pageSizes, req.PageSize)
	if d.roleErr != nil {
		return nil, d.roleErr
	}
	if !req.IncludeSystem {
		return nil, errors.New("system roles not asked for")
	}
	start := 0
	if req.PageToken != "" {
		var err error
		if start, err = strconv.Atoi(req.PageToken); err != nil {
			return nil, err
		}
	}
	if d.cutAt > 0 {
		resp := &sdkiam.ListRolesResponse{Roles: d.roles[:min(d.cutAt, len(d.roles))]}
		resp.Pagination.TotalCount = d.totalCount
		return resp, nil
	}
	end := len(d.roles)
	if d.pageSize > 0 && start+d.pageSize < end {
		end = start + d.pageSize
	}
	resp := &sdkiam.ListRolesResponse{Roles: d.roles[start:end]}
	if end < len(d.roles) {
		resp.Pagination = sdkiam.PaginationInfo{HasMore: true, NextPageToken: strconv.Itoa(end)}
	}
	if d.repeatToken {
		resp.Pagination = sdkiam.PaginationInfo{HasMore: true, NextPageToken: "0"}
	}
	return resp, nil
}

// findingAuthFactorDirectory adds a direct role lookup (AuthFactorRoleFinder)
// over every role of the stub directory, however its listing is cut.
type findingAuthFactorDirectory struct {
	*stubAuthFactorDirectory
	finds   []string // the values looked up
	findErr error
}

func (d *findingAuthFactorDirectory) FindRoles(_ context.Context, tenantID, value string) ([]sdkiam.Role, error) {
	d.finds = append(d.finds, tenantID+"/"+value)
	if d.findErr != nil {
		return nil, d.findErr
	}
	var out []sdkiam.Role
	for _, role := range d.roles {
		if role.ID == value || role.Name == value {
			out = append(out, role)
		}
	}
	return out, nil
}

// withFillerRoles returns the test directory with n custom roles of tenant t1
// ahead of its usual roles, so those fall past the first n.
func withFillerRoles(n int, extra ...sdkiam.Role) *stubAuthFactorDirectory {
	d := newAuthTestDirectory()
	filler := make([]sdkiam.Role, 0, n+len(d.roles)+len(extra))
	for i := range n {
		filler = append(filler, sdkiam.Role{ID: "f-" + strconv.Itoa(i), TenantID: "t1", Name: "filler-" + strconv.Itoa(i)})
	}
	d.roles = append(append(filler, d.roles...), extra...)
	d.pageSize = 0
	return d
}

// newAuthTestDirectory returns a directory whose tenant t1 holds alice, bob,
// carol, dave, sam and user-abc, whose tenant t2 holds erin, and whose roles
// are the system roles user, admin and so and the custom role viewer, listed
// two to a page.
func newAuthTestDirectory() *stubAuthFactorDirectory {
	d := &stubAuthFactorDirectory{
		users: map[string]sdkiam.User{"erin": {ID: "erin", TenantID: "t2"}},
		roles: []sdkiam.Role{
			{ID: "r-user", Name: "user", IsSystem: true},
			{ID: "r-admin", Name: "admin", IsSystem: true},
			{ID: "r-so", Name: "so", IsSystem: true},
			{ID: "r-viewer", TenantID: "t1", Name: "viewer"},
		},
		pageSize: 2,
	}
	for _, id := range []string{"alice", "bob", "carol", "dave", "sam", "user-abc"} {
		d.users[id] = sdkiam.User{ID: id, TenantID: "t1"}
	}
	return d
}

// issueCertFor posts csrPEM to the issuance route of target on h.
func issueCertFor(t *testing.T, h *AuthFactorHandlers, target, csrPEM string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(IssueMTLSCertRequest{CSRPEM: csrPEM})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/"+target+"/factors/mtls/issue-cert", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	registerRoutes(h).ServeHTTP(rec, req)
	return rec
}

// asCaller wires h with pep and a resolver that returns principal.
func asCaller(h *AuthFactorHandlers, pep AuthFactorPEP, principal AuthFactorPrincipal) *AuthFactorHandlers {
	h.SetAuthorization(pep, func(*http.Request) (AuthFactorPrincipal, bool) { return principal, true })
	return h
}

// TestAuthFactorAPIRest_IssueCertSubjectMustNameTheUser drives the route
// (#3055): the CA signs the subject as sent, so a request whose subject is
// not exactly the path user is refused with 400 before the CA is called.
func TestAuthFactorAPIRest_IssueCertSubjectMustNameTheUser(t *testing.T) {
	oidCN := asn1.ObjectIdentifier{2, 5, 4, 3}
	oidOU := asn1.ObjectIdentifier{2, 5, 4, 11}
	t1 := []string{"t1"}
	refused := []struct {
		name string
		tmpl *x509.CertificateRequest
	}{
		{"another user's name", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "bob", OrganizationalUnit: t1}}},
		{"empty name", &x509.CertificateRequest{Subject: pkix.Name{OrganizationalUnit: t1}}},
		{"two names", &x509.CertificateRequest{Subject: pkix.Name{OrganizationalUnit: t1, ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: oidCN, Value: "alice"}, {Type: oidCN, Value: "bob"},
		}}}},
		{"DNS name", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: t1}, DNSNames: []string{"alice.example.com"}}},
		{"email address", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: t1}, EmailAddresses: []string{"bob@example.com"}}},
		{"IP address", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: t1}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}}},
		{"another tenant's organizational unit", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: []string{"t2"}}}},
		{"two organizational units, the caller's first", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: []string{"t1", "t2"}}}},
		{"two organizational units, the caller's last", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: []string{"t2", "t1"}}}},
		{"a repeated organizational unit attribute", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: oidOU, Value: "t1"}, {Type: oidOU, Value: "t1"},
		}}}},
		{"no organizational unit", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice"}}},
		{"an organization", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: t1, Organization: []string{"acme"}}}},
		{"a serial number", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: t1, SerialNumber: "42"}}},
		{"URI", &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: t1}, URIs: []*url.URL{{Scheme: "spiffe", Host: "t1", Path: "/bob"}}}},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			testCA := newAuthTestCA(t)
			h := asCaller(newHandlerWithCA(testCA), &stubAuthFactorPEP{allowed: true},
				AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"user"}})
			rec := issueCertFor(t, h, "alice", generateAuthTestCSRPEMFrom(t, tc.tmpl))
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, authFactorErrorMessage(t, rec), "invalid csr subject: ")
			assert.Zero(t, testCA.signCalls, "a refused request is not signed")
		})
	}

	t.Run("a bad signature", func(t *testing.T) {
		testCA := newAuthTestCA(t)
		h := asCaller(newHandlerWithCA(testCA), &stubAuthFactorPEP{allowed: true},
			AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"user"}})
		block, _ := pem.Decode([]byte(generateAuthTestCSRPEM(t, "alice")))
		require.NotNil(t, block)
		block.Bytes[len(block.Bytes)-1] ^= 0xff
		rec := issueCertFor(t, h, "alice", string(pem.EncodeToMemory(block)))
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Zero(t, testCA.signCalls)
	})

	t.Run("a caller with no tenant", func(t *testing.T) {
		testCA := newAuthTestCA(t)
		h := asCaller(newHandlerWithCA(testCA), &stubAuthFactorPEP{allowed: true},
			AuthFactorPrincipal{Subject: "alice", Roles: []string{"user"}})
		rec := issueCertFor(t, h, "alice", generateAuthTestCSRPEM(t, "alice"))
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Contains(t, authFactorErrorMessage(t, rec), "invalid csr subject: ")
		assert.Zero(t, testCA.signCalls)
	})

	t.Run("an administrator naming another tenant for another user", func(t *testing.T) {
		testCA := newAuthTestCA(t)
		h := asCaller(newHandlerWithCA(testCA), &stubAuthFactorPEP{allowed: true},
			AuthFactorPrincipal{Subject: "carol", TenantID: "t1", Roles: []string{"admin"}})
		h.SetDirectory(newAuthTestDirectory())
		rec := issueCertFor(t, h, "bob", generateAuthTestCSRPEMFrom(t, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "bob", OrganizationalUnit: []string{"t2"}},
		}))
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Contains(t, authFactorErrorMessage(t, rec), "invalid csr subject: ")
		assert.Zero(t, testCA.signCalls)

		rec = issueCertFor(t, h, "bob", generateAuthTestCSRPEM(t, "bob"))
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		assert.Equal(t, 1, testCA.signCalls)
	})

	t.Run("the signer receives exactly the checked request", func(t *testing.T) {
		testCA := newAuthTestCA(t)
		h := asCaller(newHandlerWithCA(testCA), &stubAuthFactorPEP{allowed: true},
			AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"user"}})
		checked := generateAuthTestCSRPEM(t, "alice")
		smuggled := generateAuthTestCSRPEMFrom(t, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "bob", OrganizationalUnit: []string{"t2"}},
		})
		rec := issueCertFor(t, h, "alice", checked+smuggled+"trailing text\n")
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		require.Equal(t, 1, testCA.signCalls)

		want, _ := pem.Decode([]byte(checked))
		require.NotNil(t, want)
		got, rest := pem.Decode(testCA.signedPEM)
		require.NotNil(t, got, "the signer receives a PEM block")
		assert.Equal(t, "CERTIFICATE REQUEST", got.Type)
		assert.Equal(t, want.Bytes, got.Bytes, "the signed DER is the checked request")
		assert.Empty(t, rest, "nothing follows the checked request")
	})

	t.Run("the principal is resolved once", func(t *testing.T) {
		testCA := newAuthTestCA(t)
		h := newHandlerWithCA(testCA)
		resolved := 0
		h.SetAuthorization(&stubAuthFactorPEP{allowed: true}, func(*http.Request) (AuthFactorPrincipal, bool) {
			resolved++
			return AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"user"}}, true
		})
		rec := issueCertFor(t, h, "alice", generateAuthTestCSRPEM(t, "alice"))
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		assert.Equal(t, 1, resolved)
	})

	t.Run("a refused principal is still 403", func(t *testing.T) {
		testCA := newAuthTestCA(t)
		h := asCaller(newHandlerWithCA(testCA), &stubAuthFactorPEP{allowed: false},
			AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"user"}})
		rec := issueCertFor(t, h, "alice", generateAuthTestCSRPEMFrom(t, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: []string{"t2"}},
		}))
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Zero(t, testCA.signCalls)
	})

	t.Run("the user's own name", func(t *testing.T) {
		testCA := newAuthTestCA(t)
		h := asCaller(newHandlerWithCA(testCA), &stubAuthFactorPEP{allowed: true},
			AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"user"}})
		rec := issueCertFor(t, h, "alice", generateAuthTestCSRPEM(t, "alice"))
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		assert.Equal(t, 1, testCA.signCalls)
	})
}

// TestAuthFactorAPIRest_IssueCertOtherTenantRefused drives the route
// (#3333): an administrator may enrol only a user the directory holds in its
// own tenant; the caller's own enrolment needs no lookup.
func TestAuthFactorAPIRest_IssueCertOtherTenantRefused(t *testing.T) {
	admin := AuthFactorPrincipal{Subject: "carol", TenantID: "t1", Roles: []string{"admin"}}
	cases := []struct {
		name      string
		principal AuthFactorPrincipal
		dir       *stubAuthFactorDirectory // nil: no directory wired
		target    string
		want      int
	}{
		{"a user of another tenant", admin, newAuthTestDirectory(), "erin", http.StatusForbidden},
		{"an unknown user", admin, newAuthTestDirectory(), "nobody", http.StatusForbidden},
		{"a directory fault", admin, &stubAuthFactorDirectory{userErr: errors.New("iam unavailable")}, "bob", http.StatusForbidden},
		{"no directory", admin, nil, "bob", http.StatusForbidden},
		{"a caller with no tenant", AuthFactorPrincipal{Subject: "carol", Roles: []string{"admin"}}, newAuthTestDirectory(), "bob", http.StatusForbidden},
		{"a user of the caller's tenant", admin, newAuthTestDirectory(), "bob", http.StatusCreated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pep := &rolePEP{}
			h := asCaller(newHandlerWithCA(newAuthTestCA(t)), pep, tc.principal)
			if tc.dir != nil {
				h.SetDirectory(tc.dir)
			}
			rec := issueCertFor(t, h, tc.target, generateAuthTestCSRPEM(t, tc.target))
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.want == http.StatusForbidden {
				assert.Equal(t, ErrForbiddenUserID{}.Error(), authFactorErrorMessage(t, rec))
				assert.Empty(t, pep.asked, "a refused target: the PEP is not asked")
				return
			}
			require.Len(t, pep.asked, 1)
			assert.Equal(t, []string{"admin"}, pep.asked[0].Subject.Roles)
			assert.Equal(t, []string{"t1", "t1"}, tc.dir.roleTenants, "the caller's tenant roles, every page")
		})
	}

	t.Run("the caller's own enrolment needs no lookup", func(t *testing.T) {
		dir := newAuthTestDirectory()
		h := asCaller(newHandlerWithCA(newAuthTestCA(t)), &rolePEP{}, admin)
		h.SetDirectory(dir)
		rec := issueCertFor(t, h, "carol", generateAuthTestCSRPEM(t, "carol"))
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		assert.Zero(t, dir.userLookups)
		assert.Empty(t, dir.roleTenants)
	})
}

// TestAuthFactorAPIRest_IssueCertUserRoleByID drives the route (#3333): the
// caller's role values are resolved against the tenant's roles, so the
// built-in user role named by its id, a custom role carrying a built-in name,
// or a value that names no role grants nothing for another user.
func TestAuthFactorAPIRest_IssueCertUserRoleByID(t *testing.T) {
	withCustomAdmin := func() *stubAuthFactorDirectory {
		d := newAuthTestDirectory()
		d.roles = append(d.roles, sdkiam.Role{ID: "c-admin", TenantID: "t1", Name: "admin"})
		return d
	}
	cases := []struct {
		name      string
		roles     []string
		dir       *stubAuthFactorDirectory
		target    string
		want      int
		wantRoles []string // roles the PEP is asked with; nil: not asked
	}{
		{"user role by id refused for another user", []string{"r-user"}, newAuthTestDirectory(), "bob", http.StatusForbidden, nil},
		{"user role by id allowed for itself", []string{"r-user"}, newAuthTestDirectory(), "alice", http.StatusCreated, []string{"r-user"}},
		{"custom role named admin refused", []string{"c-admin"}, withCustomAdmin(), "bob", http.StatusForbidden, nil},
		{"admin by name refused when a custom role shares it", []string{"admin"}, withCustomAdmin(), "bob", http.StatusForbidden, nil},
		{"a value that names no role refused", []string{"ghost"}, newAuthTestDirectory(), "bob", http.StatusForbidden, nil},
		{"admin role by id allowed", []string{"r-user", "r-admin"}, newAuthTestDirectory(), "bob", http.StatusCreated, []string{"r-admin"}},
		{"a role listing fault refused", []string{"admin"}, &stubAuthFactorDirectory{users: newAuthTestDirectory().users, roleErr: errors.New("iam unavailable")}, "bob", http.StatusForbidden, nil},
		{"a repeated page token refused", []string{"admin"}, func() *stubAuthFactorDirectory { d := newAuthTestDirectory(); d.repeatToken = true; return d }(), "bob", http.StatusForbidden, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pep := &stubAuthFactorPEP{allowed: true}
			h := asCaller(newHandlerWithCA(newAuthTestCA(t)), pep, AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: tc.roles})
			h.SetDirectory(tc.dir)
			rec := issueCertFor(t, h, tc.target, generateAuthTestCSRPEM(t, tc.target))
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.wantRoles == nil {
				assert.Nil(t, pep.last, "the PEP is not asked")
				return
			}
			require.NotNil(t, pep.last)
			assert.Equal(t, tc.wantRoles, pep.last.Subject.Roles)
		})
	}
}

// A role list a backend cuts short is never read as the whole list: with no
// direct lookup a full last page that proves nothing refuses; with one, a role
// past the cut resolves, and a custom role with a reserved name past it is
// still seen (#3333).
func TestAuthFactorAPIRest_IssueCertTruncatedRoleList(t *testing.T) {
	cut := func(d *stubAuthFactorDirectory) *stubAuthFactorDirectory { d.cutAt = 100; return d }
	customAdmin := sdkiam.Role{ID: "c-admin", TenantID: "t1", Name: "admin"}
	cases := []struct {
		name  string
		roles []string
		dir   AuthFactorDirectory
		want  int
	}{
		{"100 roles with no token and no total refused", []string{"admin"}, cut(withFillerRoles(96)), http.StatusForbidden},
		{"100 roles with a matching total read as complete", []string{"admin"}, func() AuthFactorDirectory { d := cut(withFillerRoles(96)); d.totalCount = 100; return d }(), http.StatusCreated},
		{"a last page shorter than the page size is complete", []string{"admin"}, cut(withFillerRoles(90)), http.StatusCreated},
		{"a short last page with a larger total refused", []string{"admin"}, func() AuthFactorDirectory { d := cut(withFillerRoles(46)); d.totalCount = 60; return d }(), http.StatusForbidden},
		{"a role listed twice does not make up the total", []string{"admin"}, func() AuthFactorDirectory {
			d := cut(withFillerRoles(46, sdkiam.Role{ID: "f-0", TenantID: "t1", Name: "filler-0"}))
			d.totalCount = 51
			return d
		}(), http.StatusForbidden},
		{"a short last page with a matching total is complete", []string{"admin"}, func() AuthFactorDirectory { d := cut(withFillerRoles(46)); d.totalCount = 50; return d }(), http.StatusCreated},
		{"lookup: admin past the first 100 allowed", []string{"admin"}, &findingAuthFactorDirectory{stubAuthFactorDirectory: cut(withFillerRoles(150))}, http.StatusCreated},
		{"lookup: admin by id past the first 100 allowed", []string{"r-admin"}, &findingAuthFactorDirectory{stubAuthFactorDirectory: cut(withFillerRoles(150))}, http.StatusCreated},
		{"lookup: a custom role named admin past the first 100 refused", []string{"c-admin"}, &findingAuthFactorDirectory{stubAuthFactorDirectory: cut(withFillerRoles(150, customAdmin))}, http.StatusForbidden},
		{"lookup: admin by name refused when a custom role past the first 100 shares it", []string{"admin"}, &findingAuthFactorDirectory{stubAuthFactorDirectory: cut(withFillerRoles(150, customAdmin))}, http.StatusForbidden},
		{"lookup: a value that names no role refused", []string{"ghost"}, &findingAuthFactorDirectory{stubAuthFactorDirectory: cut(withFillerRoles(150))}, http.StatusForbidden},
		{"lookup: a lookup fault refused", []string{"admin"}, &findingAuthFactorDirectory{stubAuthFactorDirectory: cut(withFillerRoles(150)), findErr: errors.New("iam unavailable")}, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pep := &stubAuthFactorPEP{allowed: true}
			h := asCaller(newHandlerWithCA(newAuthTestCA(t)), pep, AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: tc.roles})
			h.SetDirectory(tc.dir)
			rec := issueCertFor(t, h, "bob", generateAuthTestCSRPEM(t, "bob"))
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.want == http.StatusForbidden {
				assert.Nil(t, pep.last, "the PEP is not asked")
			}
			switch d := tc.dir.(type) {
			case *findingAuthFactorDirectory:
				assert.Empty(t, d.roleTenants, "a direct lookup lists no roles")
				assert.Equal(t, []string{"t1/" + tc.roles[0]}, d.finds)
			case *stubAuthFactorDirectory:
				assert.Equal(t, []int{authFactorRolePageSize}, d.pageSizes, "the listing asks for an explicit page size")
			}
		})
	}
}

// A role listing is followed through every page with a distinct token, with
// no page cap; a repeated token and the request deadline bound it (#3333).
func TestAuthFactorAPIRest_IssueCertFollowsEveryRolePage(t *testing.T) {
	paged := func() *stubAuthFactorDirectory {
		d := newAuthTestDirectory()
		roles := []sdkiam.Role{{ID: "r-admin", Name: "admin", IsSystem: true}}
		for i := range 100 {
			roles = append(roles, sdkiam.Role{ID: "f-" + strconv.Itoa(i), TenantID: "t1", Name: "filler-" + strconv.Itoa(i)})
		}
		d.roles = roles
		d.pageSize = 1
		return d
	}
	issue := func(t *testing.T, dir *stubAuthFactorDirectory) int {
		h := asCaller(newHandlerWithCA(newAuthTestCA(t)), &stubAuthFactorPEP{allowed: true},
			AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"admin"}})
		h.SetDirectory(dir)
		return issueCertFor(t, h, "bob", generateAuthTestCSRPEM(t, "bob")).Code
	}

	t.Run("101 pages with distinct tokens", func(t *testing.T) {
		dir := paged()
		require.Equal(t, http.StatusCreated, issue(t, dir))
		assert.Len(t, dir.roleTenants, 101, "every page is read")
	})
	t.Run("a repeated token", func(t *testing.T) {
		dir := paged()
		dir.repeatToken = true
		assert.Equal(t, http.StatusForbidden, issue(t, dir))
		assert.Len(t, dir.roleTenants, 2)
	})
	t.Run("a cancelled request", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := listAllRoles(ctx, paged(), "t1")
		require.ErrorIs(t, err, context.Canceled)
	})
}

// fixedAuthFactorDirectory answers every lookup with the same user and role
// page, either of which may be nil.
type fixedAuthFactorDirectory struct {
	user *sdkiam.User
	page *sdkiam.ListRolesResponse
}

func (d fixedAuthFactorDirectory) GetUser(context.Context, string, string) (*sdkiam.User, error) {
	return d.user, nil
}

func (d fixedAuthFactorDirectory) ListRoles(context.Context, string, *sdkiam.ListRolesRequest) (*sdkiam.ListRolesResponse, error) {
	return d.page, nil
}

// A directory answer that is empty or contradicts itself refuses enrolment
// for another user although the PEP would grant it.
func TestAuthFactorAPIRest_IssueCertMalformedDirectoryAnswerRefused(t *testing.T) {
	bob := &sdkiam.User{ID: "bob", TenantID: "t1"}
	complete := &sdkiam.ListRolesResponse{Roles: []sdkiam.Role{{ID: "r-admin", Name: "admin", IsSystem: true}}}
	more := &sdkiam.ListRolesResponse{Roles: complete.Roles}
	more.Pagination.HasMore = true
	cases := []struct {
		name string
		dir  fixedAuthFactorDirectory
		want int
	}{
		{"a complete answer", fixedAuthFactorDirectory{user: bob, page: complete}, http.StatusCreated},
		{"no user and no error", fixedAuthFactorDirectory{page: complete}, http.StatusForbidden},
		{"no role page and no error", fixedAuthFactorDirectory{user: bob}, http.StatusForbidden},
		{"more pages with no token", fixedAuthFactorDirectory{user: bob, page: more}, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := asCaller(newHandlerWithCA(newAuthTestCA(t)), &stubAuthFactorPEP{allowed: true},
				AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"admin"}})
			h.SetDirectory(tc.dir)
			assert.Equal(t, tc.want, issueCertFor(t, h, "bob", generateAuthTestCSRPEM(t, "bob")).Code)
		})
	}
}

// A certificate request block whose content is not a request is refused.
func TestAuthFactorAPIRest_CheckCSRSubjectMalformedRequest(t *testing.T) {
	var invalid ErrInvalidCSRPEM
	require.ErrorAs(t, checkCSRSubject([]byte("not DER"), "alice", "t1"), &invalid)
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
