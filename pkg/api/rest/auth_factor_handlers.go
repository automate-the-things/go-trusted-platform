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

// Package rest provides REST API handlers for the trusted platform services.
package rest

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth/iamuser"
)

// authCA is the minimal interface required from the CA by AuthFactorHandlers.
// Using a narrow internal interface allows tests to inject lightweight stubs
// without satisfying the full quicbaasca.CACertificateAuthority surface.
type authCA interface {
	// SignCSR signs a PEM-encoded CSR and returns the issued certificate.
	SignCSR(ctx context.Context, csrPEM []byte, opts *quicbaasca.SignOptions) (*x509.Certificate, error)
	// TrustedRootCertPool returns the trusted root pool for validating a leaf cert.
	TrustedRootCertPool(cert *x509.Certificate) (*x509.CertPool, error)
	// CABundle returns the CA certificate bundle in PEM format.
	CABundle() ([]byte, error)
}

// AuthFactorCA is the CA the auth-factor handlers sign and verify with.
type AuthFactorCA = authCA

// =============================================================================
// Auth Factor Handler Errors (typed)
// =============================================================================

// ErrAuthServiceNotAvailable is returned when no CA is wired to the handler.
type ErrAuthServiceNotAvailable struct{}

func (e ErrAuthServiceNotAvailable) Error() string {
	return "auth service not available"
}

// ErrAAGUIDNotFound is returned when the requested AAGUID is unknown.
type ErrAAGUIDNotFound struct{ AAGUID string }

func (e ErrAAGUIDNotFound) Error() string {
	return "aaguid not found: " + e.AAGUID
}

// ErrMTLSClientCertRequired is returned when no client certificate is presented.
type ErrMTLSClientCertRequired struct{}

func (e ErrMTLSClientCertRequired) Error() string {
	return "mTLS client certificate required"
}

// ErrMTLSCertValidationFailed is returned when client cert chain validation fails.
type ErrMTLSCertValidationFailed struct{ Reason string }

func (e ErrMTLSCertValidationFailed) Error() string {
	return "mTLS certificate validation failed: " + e.Reason
}

// ErrCSRRequired is returned when the CSR PEM field is missing.
type ErrCSRRequired struct{}

func (e ErrCSRRequired) Error() string { return "csr_pem is required" }

// ErrInvalidCSRPEM is returned when the provided PEM cannot be parsed as a CSR.
type ErrInvalidCSRPEM struct{ Reason string }

func (e ErrInvalidCSRPEM) Error() string { return "invalid csr_pem: " + e.Reason }

// ErrCSRNotBound is returned when a CSR names an identity other than the
// account the certificate is issued to: a subject CN or OU, or a SAN, that is
// not the target user's username, tenant or email.
type ErrCSRNotBound struct{ Reason string }

func (e ErrCSRNotBound) Error() string {
	return "csr_pem does not name the target account: " + e.Reason
}

// ErrCertIssueFailed is returned when CSR signing fails.
type ErrCertIssueFailed struct{ Reason string }

func (e ErrCertIssueFailed) Error() string { return "certificate issuance failed: " + e.Reason }

// ErrForbiddenUserID is returned when the caller is not authorized to act on
// the supplied user ID.
type ErrForbiddenUserID struct{}

func (e ErrForbiddenUserID) Error() string {
	return "forbidden: caller may not act on behalf of this user"
}

// ErrMFAPolicyInvalid is returned when the MFA policy payload is invalid.
type ErrMFAPolicyInvalid struct{ Reason string }

func (e ErrMFAPolicyInvalid) Error() string { return "invalid mfa policy: " + e.Reason }

// =============================================================================
// Auth Factor Request / Response types
// =============================================================================

// AAGUIDLookupResponse is the payload returned by GET /api/v1/auth/factors/aaguid-lookup.
type AAGUIDLookupResponse struct {
	AAGUID         string `json:"aaguid"`
	Name           string `json:"name"`
	Icon           string `json:"icon,omitempty"`
	Vendor         string `json:"vendor"`
	Model          string `json:"model"`
	MetadataStatus string `json:"metadata_status"`
}

// IssueMTLSCertRequest is the payload for POST /api/v1/users/{id}/factors/mtls/issue-cert.
type IssueMTLSCertRequest struct {
	CSRPEM string `json:"csr_pem"`
}

// IssueMTLSCertResponse carries the issued certificate.
type IssueMTLSCertResponse struct {
	CertPEM  string `json:"cert_pem"`
	ChainPEM string `json:"chain_pem,omitempty"`
}

// MFAPolicyResponse is returned by GET /api/v1/tenants/{id}/security/mfa-policy.
type MFAPolicyResponse struct {
	TenantID               string `json:"tenant_id"`
	RequireMultipleFactors bool   `json:"require_multiple_factors"`
	MinFactorCount         int    `json:"min_factor_count"`
}

// MFAPolicyRequest is the payload for PUT /api/v1/tenants/{id}/security/mfa-policy.
type MFAPolicyUpdateRequest struct {
	RequireMultipleFactors bool `json:"require_multiple_factors"`
	MinFactorCount         int  `json:"min_factor_count"`
}

// =============================================================================
// AAGUID registry — static well-known entries + 24-hour TTL cache
// =============================================================================

// aaguidEntry is a cached AAGUID lookup result.
type aaguidEntry struct {
	resp     AAGUIDLookupResponse
	cachedAt time.Time
}

// aaguidCacheTTL is the lifetime of a cached AAGUID lookup.
const aaguidCacheTTL = 24 * time.Hour

// wellKnownAAGUIDs provides a vendor-agnostic baseline registry of certified
// FIDO2 authenticators. This list is extended by the cache as new devices
// are encountered. The keys are lowercase UUID strings.
var wellKnownAAGUIDs = map[string]AAGUIDLookupResponse{
	// YubiKey 5 series (FIDO2)
	"ee882879-721c-4913-9775-3dfcce97072a": {
		AAGUID:         "ee882879-721c-4913-9775-3dfcce97072a",
		Name:           "YubiKey 5 Series",
		Vendor:         "Yubico",
		Model:          "YubiKey 5 Series",
		MetadataStatus: "FIDO_CERTIFIED_L1",
	},
	// YubiKey 5C NFC
	"c1f9a0bc-1dd2-404a-b27f-8e29047a43fd": {
		AAGUID:         "c1f9a0bc-1dd2-404a-b27f-8e29047a43fd",
		Name:           "YubiKey 5C NFC",
		Vendor:         "Yubico",
		Model:          "YubiKey 5C NFC",
		MetadataStatus: "FIDO_CERTIFIED_L1",
	},
	// Windows Hello (PIN/TPM)
	"08987058-cadc-4b81-b6e1-30de50dcbe96": {
		AAGUID:         "08987058-cadc-4b81-b6e1-30de50dcbe96",
		Name:           "Windows Hello",
		Vendor:         "Microsoft",
		Model:          "Windows Hello (Software Authenticator)",
		MetadataStatus: "NOT_FIDO_CERTIFIED",
	},
	// Touch ID / Face ID on macOS / iOS
	"adce0002-35bc-c60a-648b-0b25f1f05503": {
		AAGUID:         "adce0002-35bc-c60a-648b-0b25f1f05503",
		Name:           "Apple Touch ID",
		Vendor:         "Apple",
		Model:          "Touch ID / Face ID",
		MetadataStatus: "FIDO_CERTIFIED",
	},
	// Android built-in authenticator
	"b93fd961-f2e6-462f-b122-82002247de78": {
		AAGUID:         "b93fd961-f2e6-462f-b122-82002247de78",
		Name:           "Android Authenticator",
		Vendor:         "Google",
		Model:          "Android Built-in Authenticator",
		MetadataStatus: "FIDO_CERTIFIED",
	},
}

// =============================================================================
// MFA policy in-memory store (per-tenant, persisted across requests)
// =============================================================================

// mfaPolicy holds the per-tenant MFA configuration.
type mfaPolicy struct {
	RequireMultipleFactors bool
	MinFactorCount         int
}

// =============================================================================
// AuthFactorHandlers
// =============================================================================

// AuthFactorHandlers implements the M12 auth factor REST endpoints:
//
//	GET  /api/v1/auth/factors/aaguid-lookup
//	HEAD /api/v1/auth/mtls/probe
//	POST /api/v1/users/{id}/factors/mtls/issue-cert
//	GET  /api/v1/tenants/{id}/security/mfa-policy
//	PUT  /api/v1/tenants/{id}/security/mfa-policy
//
// The handler holds a reference to the platform CA for certificate issuance
// and an in-memory MFA policy store. The AAGUID cache is package-level to
// survive handler recreation across tests.
// go-qrdb has no auth-factor permission constant, so the platform names the
// resource and action of auth-factor enrolment here: the IAM PEP decides
// the permission authfactor:enroll.
const (
	// AuthFactorResource is the IAM resource of auth-factor enrolment.
	AuthFactorResource = "authfactor"
	// AuthFactorEnrollAction is the IAM action a principal needs to have a
	// client-auth certificate issued for a user.
	AuthFactorEnrollAction = "enroll"

	authFactorPEPTimeout = 5 * time.Second

	// authFactorSelfRole is go-qrdb's built-in user role: it carries
	// authfactor:enroll for the caller's own user id only.
	authFactorSelfRole = "user"
)

// AuthFactorPEP is the IAM decision point the auth-factor handlers ask
// before issuing a certificate; quicbaassdk.IAMPEPClient satisfies it.
type AuthFactorPEP interface {
	Check(ctx context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error)
}

// AuthFactorPrincipal is the authenticated caller of an auth-factor request.
type AuthFactorPrincipal struct {
	Subject  string
	TenantID string
	Roles    []string
}

// AuthFactorPrincipalResolver returns the authenticated principal of r, or
// false when the request carries none.
type AuthFactorPrincipalResolver func(r *http.Request) (AuthFactorPrincipal, bool)

type AuthFactorHandlers struct {
	ca     authCA
	logger *slog.Logger

	// source, when set, supplies the CA on each request in place of ca.
	source func() AuthFactorCA

	// aaguid cache — keyed by lowercase UUID string
	cacheMu sync.RWMutex
	cache   map[string]aaguidEntry

	// MFA policy store — keyed by tenant ID
	policyMu sync.RWMutex
	policies map[string]mfaPolicy

	// authMu guards what certificate issuance is authorized with, all of
	// which can be replaced while requests are served: the IAM PEP and the
	// resolver of the request's authenticated principal (SetAuthorization),
	// and the user directory (WithUsers).
	authMu    sync.RWMutex
	pep       AuthFactorPEP
	principal AuthFactorPrincipalResolver
	// users looks up the account a certificate is issued to, in the
	// caller's tenant; nil refuses certificate issuance.
	users AuthFactorUsers
}

// AuthFactorUsers looks up the IAM account a client certificate is issued
// to. The go-quicbaas SDK UserClient satisfies it.
type AuthFactorUsers interface {
	Get(ctx context.Context, tenantID, userID string) (*sdkiam.User, error)
}

// WithUsers sets the IAM user lookup that binds an issued certificate to its
// target account: the certificate's CN is the account's username, its OU the
// caller's tenant, and its only SAN the account's email. Only an active
// account is issued a certificate. Without it the issuance route refuses
// every request.
func (h *AuthFactorHandlers) WithUsers(users AuthFactorUsers) *AuthFactorHandlers {
	h.authMu.Lock()
	defer h.authMu.Unlock()
	h.users = users
	return h
}

// authFactorEnrollScope is the token scope a bearer must carry to issue.
const authFactorEnrollScope = AuthFactorResource + ":" + AuthFactorEnrollAction

// WithAuthorization sets the IAM PEP that decides certificate issuance and
// resolves the request's principal through guard (SetAuthorization with
// GuardPrincipal). A nil guard or pep refuses issuance.
func (h *AuthFactorHandlers) WithAuthorization(guard *ScopeGuard, pep AuthFactorPEP) *AuthFactorHandlers {
	h.SetAuthorization(pep, GuardPrincipal(guard, h.logger))
	return h
}

// GuardPrincipal resolves the principal of an auth-factor request through
// guard. A bearer carries the scopes it was issued with: a scoped-down token
// held by a factor administrator must not borrow the holder's full
// permission, so a bearer must itself grant authfactor:enroll as well as the
// PEP allowing its holder. A nil guard resolves no principal.
func GuardPrincipal(guard *ScopeGuard, logger *slog.Logger) AuthFactorPrincipalResolver {
	if guard == nil {
		return nil
	}
	return func(r *http.Request) (AuthFactorPrincipal, bool) {
		caller, err := guard.identify(r)
		if err != nil || caller == nil || caller.Subject == "" {
			return AuthFactorPrincipal{}, false
		}
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			if scopeErr := caller.RequireScope(authFactorEnrollScope); scopeErr != nil {
				if logger != nil {
					logger.Warn("auth-factor issuance refused: the bearer does not grant the scope",
						"subject", caller.Subject, "scope", authFactorEnrollScope)
				}
				return AuthFactorPrincipal{}, false
			}
		}
		return AuthFactorPrincipal{Subject: caller.Subject, TenantID: caller.TenantID, Roles: caller.Roles}, true
	}
}

// NewAuthFactorHandlers creates an AuthFactorHandlers. ca may be nil when the
// CA service is not configured; cert issuance handlers will return 503.
// The ca parameter accepts quicbaasca.CACertificateAuthority which satisfies authCA.
func NewAuthFactorHandlers(ca quicbaasca.CACertificateAuthority, logger *slog.Logger) *AuthFactorHandlers {
	if logger == nil {
		logger = slog.Default()
	}
	h := &AuthFactorHandlers{
		logger:   logger,
		cache:    make(map[string]aaguidEntry),
		policies: make(map[string]mfaPolicy),
	}
	if ca != nil {
		h.ca = ca
	}
	return h
}

// WithCASource makes the handlers read their CA from src on every request
// instead of the CA given to NewAuthFactorHandlers, so a CA swapped in at
// runtime (InitCA) is served without a restart. A nil from src answers 503.
func (h *AuthFactorHandlers) WithCASource(src func() AuthFactorCA) *AuthFactorHandlers {
	h.source = src
	return h
}

// currentCA returns the CA for this request: the source's when one is set,
// else the CA fixed at construction. Read it once per request.
func (h *AuthFactorHandlers) currentCA() authCA {
	if h.source != nil {
		return h.source()
	}
	return h.ca
}

// RegisterRoutes attaches all auth factor routes to the provided mux router.
func (h *AuthFactorHandlers) RegisterRoutes(router *mux.Router) {
	h.RegisterRoutesWithIssuer(router, router)
}

// RegisterRoutesWithIssuer attaches the auth factor routes to router and
// the certificate issuance route to issuer, so a caller can mount issuance
// behind the middleware that authenticates the principal callerAuthorized
// resolves.
func (h *AuthFactorHandlers) RegisterRoutesWithIssuer(router, issuer *mux.Router) {
	router.HandleFunc("/api/v1/auth/factors/aaguid-lookup", h.handleAAGUIDLookup).Methods(http.MethodGet)
	router.HandleFunc("/api/v1/auth/mtls/probe", h.handleMTLSProbe).Methods(http.MethodHead)
	issuer.HandleFunc("/api/v1/users/{id}/factors/mtls/issue-cert", h.handleIssueCert).Methods(http.MethodPost)
	router.HandleFunc("/api/v1/tenants/{id}/security/mfa-policy", h.handleGetMFAPolicy).Methods(http.MethodGet)
	router.HandleFunc("/api/v1/tenants/{id}/security/mfa-policy", h.handlePutMFAPolicy).Methods(http.MethodPut)

	h.logger.Info("Auth factor REST routes registered")
}

// SetAuthorization wires the IAM PEP and the principal resolver that decide
// certificate issuance. Either may be nil: issuance is then refused. Safe to
// call while requests are served.
func (h *AuthFactorHandlers) SetAuthorization(pep AuthFactorPEP, principal AuthFactorPrincipalResolver) {
	h.authMu.Lock()
	defer h.authMu.Unlock()
	h.pep = pep
	h.principal = principal
}

// SetPEP replaces the IAM PEP and keeps the principal resolver.
func (h *AuthFactorHandlers) SetPEP(pep AuthFactorPEP) {
	h.authMu.Lock()
	defer h.authMu.Unlock()
	h.pep = pep
}

// =============================================================================
// Gap 1 — AAGUID lookup
// =============================================================================

// handleAAGUIDLookup handles GET /api/v1/auth/factors/aaguid-lookup?aaguid=<uuid>
func (h *AuthFactorHandlers) handleAAGUIDLookup(w http.ResponseWriter, r *http.Request) {
	aaguid := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("aaguid")))
	if aaguid == "" {
		h.writeError(w, http.StatusBadRequest, ErrMissingRequiredField{Field: "aaguid"})
		return
	}

	// Probe cache first.
	if entry, ok := h.lookupCache(aaguid); ok {
		h.writeJSON(w, http.StatusOK, entry)
		return
	}

	// Fall back to static well-known registry.
	if known, ok := wellKnownAAGUIDs[aaguid]; ok {
		h.storeCache(aaguid, known)
		h.writeJSON(w, http.StatusOK, known)
		return
	}

	h.writeError(w, http.StatusNotFound, ErrAAGUIDNotFound{AAGUID: aaguid})
}

// lookupCache returns the cached entry if present and not expired.
func (h *AuthFactorHandlers) lookupCache(aaguid string) (AAGUIDLookupResponse, bool) {
	h.cacheMu.RLock()
	defer h.cacheMu.RUnlock()
	entry, ok := h.cache[aaguid]
	if !ok {
		return AAGUIDLookupResponse{}, false
	}
	if time.Since(entry.cachedAt) > aaguidCacheTTL {
		return AAGUIDLookupResponse{}, false
	}
	return entry.resp, true
}

// storeCache inserts or refreshes a cache entry.
func (h *AuthFactorHandlers) storeCache(aaguid string, resp AAGUIDLookupResponse) {
	h.cacheMu.Lock()
	defer h.cacheMu.Unlock()
	h.cache[aaguid] = aaguidEntry{resp: resp, cachedAt: time.Now()}
}

// =============================================================================
// Gap 2 — mTLS probe
// =============================================================================

// handleMTLSProbe handles HEAD /api/v1/auth/mtls/probe.
//
// Returns:
//
//	204 No Content — client cert present and chain validates against platform CA
//	401 Unauthorized — no client cert (or validation failed)
func (h *AuthFactorHandlers) handleMTLSProbe(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// Validate the leaf certificate against the trusted root when a CA is
	// available. If the CA is not wired we accept presence of the cert as
	// sufficient (the TLS layer already verified the chain).
	if ca := h.currentCA(); ca != nil {
		leaf := r.TLS.PeerCertificates[0]
		pool, err := ca.TrustedRootCertPool(leaf)
		if err != nil {
			h.logger.Warn("mTLS probe: failed to obtain trusted root pool", "error", err)
			// Degrade gracefully: accept the cert without chain validation.
		} else if pool != nil {
			// KeyUsages must be explicit: an empty list means serverAuth,
			// which rejects every clientAuth certificate the probe exists for.
			_, verifyErr := leaf.Verify(x509.VerifyOptions{
				Roots:     pool,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			})
			if verifyErr != nil {
				h.logger.Debug("mTLS probe: cert validation failed", "error", verifyErr)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// =============================================================================
// Gap 3 — cert issuance from CSR
// =============================================================================

// handleIssueCert handles POST /api/v1/users/{id}/factors/mtls/issue-cert.
//
// The handler signs the supplied CSR with the platform CA using a clientAuth
// EKU profile. Authorization is the IAM PEP's decision (callerAuthorized):
// the request's authenticated principal needs authfactor:enroll, and the
// request is refused with 403 otherwise, whatever client certificate it
// presents. The decision names the target account and tenant, and only an active
// account of the principal's tenant is issued a certificate.
func (h *AuthFactorHandlers) handleIssueCert(w http.ResponseWriter, r *http.Request) {
	// Read the CA once: a swap mid-request must not split signing and
	// the bundle across two CAs.
	ca := h.currentCA()
	if ca == nil {
		h.writeError(w, http.StatusServiceUnavailable, ErrAuthServiceNotAvailable{})
		return
	}

	userID := mux.Vars(r)["id"]
	if userID == "" {
		h.writeError(w, http.StatusBadRequest, ErrMissingRequiredField{Field: "id"})
		return
	}

	// Authorization: the IAM PEP decides for the authenticated principal,
	// naming the target account and tenant.
	caller, ok := h.callerAuthorized(r, userID)
	if !ok {
		h.writeError(w, http.StatusForbidden, ErrForbiddenUserID{})
		return
	}
	tenantID := caller.TenantID

	var req IssueMTLSCertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	if req.CSRPEM == "" {
		h.writeError(w, http.StatusBadRequest, ErrCSRRequired{})
		return
	}

	// Validate that the payload is a PEM-encoded, self-signed certificate
	// request.
	block, _ := pem.Decode([]byte(req.CSRPEM))
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		h.writeError(w, http.StatusBadRequest, ErrInvalidCSRPEM{Reason: "PEM block not found or not a CERTIFICATE REQUEST"})
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, ErrInvalidCSRPEM{Reason: err.Error()})
		return
	}
	if err := csr.CheckSignature(); err != nil {
		h.writeError(w, http.StatusBadRequest, ErrInvalidCSRPEM{Reason: "signature: " + err.Error()})
		return
	}

	// Bind the certificate to the target account: the CSR may name no other
	// identity, and the CA is told the account's username and tenant.
	target, status, err := h.issueTarget(r.Context(), tenantID, userID)
	if err != nil {
		h.writeError(w, status, err)
		return
	}
	if err := csrBoundTo(csr, target, tenantID); err != nil {
		h.writeError(w, http.StatusBadRequest, err)
		return
	}

	// Sign with EKU=clientAuth profile. The platform CA's "client" profile
	// sets x509.ExtKeyUsageClientAuth by convention.
	opts := &quicbaasca.SignOptions{
		Profile:      "client",
		ValidityDays: 365,
		Subject: &quicbaasca.CASubject{
			CommonName:         target.Username,
			OrganizationalUnit: tenantID,
		},
		TenantID: tenantID,
	}
	cert, err := ca.SignCSR(r.Context(), []byte(req.CSRPEM), opts)
	if err != nil {
		h.logger.Error("CSR signing failed", "user_id", userID, "error", err)
		h.writeError(w, http.StatusBadRequest, ErrCertIssueFailed{Reason: err.Error()})
		return
	}
	if err := certBoundTo(cert, target, tenantID); err != nil {
		h.logger.Error("issued certificate is not bound to its account", "user_id", userID, "error", err)
		h.writeError(w, http.StatusInternalServerError, ErrCertIssueFailed{Reason: err.Error()})
		return
	}

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	// Build chain PEM from CA.
	var chainPEM string
	if bundle, bundleErr := ca.CABundle(); bundleErr == nil {
		chainPEM = string(bundle)
	}

	h.writeJSON(w, http.StatusCreated, IssueMTLSCertResponse{
		CertPEM:  string(certPEM),
		ChainPEM: chainPEM,
	})
}

// callerAuthorized returns the request's authenticated principal when the
// IAM PEP grants it action AuthFactorEnrollAction on resource
// AuthFactorResource for the enrolment of userID's certificate. For the
// caller's own user id the PEP decides on all its roles; for any other user
// id it decides on its roles without authFactorSelfRole, so a caller that
// holds the permission through that role alone is refused (an administrator
// holds it through admin or so). The decision names the target account and
// tenant, so a policy can tell the two apart as well. A request with no
// principal, a principal without a subject or tenant, no user id, no PEP
// wired, a PEP error or a denial is refused; client-certificate names grant
// nothing.
func (h *AuthFactorHandlers) callerAuthorized(r *http.Request, userID string) (AuthFactorPrincipal, bool) {
	h.authMu.RLock()
	pep, resolve := h.pep, h.principal
	h.authMu.RUnlock()
	if pep == nil || resolve == nil {
		return AuthFactorPrincipal{}, false
	}
	principal, ok := resolve(r)
	if !ok || principal.Subject == "" || principal.TenantID == "" || userID == "" {
		return AuthFactorPrincipal{}, false
	}
	roles := principal.Roles
	if userID != principal.Subject {
		// Another user's factor: the grant must come through a role other
		// than user, which carries the permission for the caller alone.
		roles = withoutRole(principal.Roles, authFactorSelfRole)
		if len(roles) == 0 {
			h.logger.Warn("auth-factor enrolment for another user refused: the caller holds no role but user",
				"user_id", userID, "subject", principal.Subject)
			return AuthFactorPrincipal{}, false
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), authFactorPEPTimeout)
	defer cancel()
	resp, err := pep.Check(ctx, &sdkiam.CheckRequest{
		Subject: sdkiam.CheckSubject{
			ID:       principal.Subject,
			TenantID: principal.TenantID,
			Roles:    roles,
		},
		Action:   AuthFactorEnrollAction,
		Resource: AuthFactorResource,
		TenantID: principal.TenantID,
		Context: map[string]interface{}{
			"target_user_id":   userID,
			"target_tenant_id": principal.TenantID,
		},
	})
	if err != nil {
		h.logger.Warn("auth-factor IAM check failed", "user_id", userID, "subject", principal.Subject, "error", err)
		return AuthFactorPrincipal{}, false
	}
	if resp == nil || !resp.Allowed {
		return AuthFactorPrincipal{}, false
	}
	return principal, true
}

// issueTarget looks up the account a certificate is issued to in the
// caller's tenant. Only an active account (iamuser.Active, the one lifecycle
// rule every authentication path applies) is issued a certificate: an
// account of another tenant, none, or one that is not active is refused as
// forbidden, so the route does not tell them apart or reveal a lifecycle.
func (h *AuthFactorHandlers) issueTarget(ctx context.Context, tenantID, userID string) (*sdkiam.User, int, error) {
	h.authMu.RLock()
	users := h.users
	h.authMu.RUnlock()
	if users == nil {
		return nil, http.StatusServiceUnavailable, ErrAuthServiceNotAvailable{}
	}
	ctx, cancel := context.WithTimeout(ctx, authFactorPEPTimeout)
	defer cancel()
	user, err := users.Get(ctx, tenantID, userID)
	switch {
	case err != nil && sdkerrors.IsNotFound(err):
		return nil, http.StatusForbidden, ErrForbiddenUserID{}
	case err != nil:
		h.logger.Warn("auth-factor target lookup failed", "user_id", userID, "error", err)
		return nil, http.StatusServiceUnavailable, ErrAuthServiceNotAvailable{}
	case user == nil || user.Username == "" || (user.TenantID != "" && user.TenantID != tenantID):
		return nil, http.StatusForbidden, ErrForbiddenUserID{}
	case !iamuser.Active(user):
		return nil, http.StatusForbidden, ErrForbiddenUserID{}
	}
	return user, 0, nil
}

// The only subject attributes a client certificate CSR may name.
var (
	oidCommonName         = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidOrganizationalUnit = asn1.ObjectIdentifier{2, 5, 4, 11}
)

// csrBoundTo refuses a CSR that names any identity but the target account:
// its subject may name no attribute but CN and OU (a SERIALNUMBER, O,
// emailAddress or any other attribute is refused, since a certificate's
// identity field is configurable and a CA may copy the CSR subject); its CN,
// when set, must be the username; each OU the tenant; each email SAN the
// account's email; and it may carry no DNS, IP or URI SAN. The CA copies a
// CSR's SANs onto the certificate, and certificate principals resolve an
// email SAN before the CN, so an unchecked SAN would let the holder
// authenticate as another account.
func csrBoundTo(csr *x509.CertificateRequest, user *sdkiam.User, tenantID string) error {
	for _, name := range csr.Subject.Names {
		if !name.Type.Equal(oidCommonName) && !name.Type.Equal(oidOrganizationalUnit) {
			return ErrCSRNotBound{Reason: "subject names an attribute other than CN and OU"}
		}
	}
	if cn := csr.Subject.CommonName; cn != "" && cn != user.Username {
		return ErrCSRNotBound{Reason: "subject CN is not the account's username"}
	}
	for _, ou := range csr.Subject.OrganizationalUnit {
		if ou != tenantID {
			return ErrCSRNotBound{Reason: "subject OU is not the account's tenant"}
		}
	}
	for _, email := range csr.EmailAddresses {
		if user.Email == "" || !strings.EqualFold(email, user.Email) {
			return ErrCSRNotBound{Reason: "email SAN is not the account's email"}
		}
	}
	if len(csr.DNSNames) > 0 || len(csr.IPAddresses) > 0 || len(csr.URIs) > 0 {
		return ErrCSRNotBound{Reason: "a client certificate carries no DNS, IP or URI SAN"}
	}
	return nil
}

// certBoundTo checks the issued certificate names the target account and
// nothing else, whatever the CA did with the subject override.
func certBoundTo(cert *x509.Certificate, user *sdkiam.User, tenantID string) error {
	if cert.Subject.CommonName != user.Username {
		return ErrCSRNotBound{Reason: "issued CN is not the account's username"}
	}
	if len(cert.Subject.OrganizationalUnit) != 1 || cert.Subject.OrganizationalUnit[0] != tenantID {
		return ErrCSRNotBound{Reason: "issued OU is not the account's tenant"}
	}
	for _, email := range cert.EmailAddresses {
		if !strings.EqualFold(email, user.Email) {
			return ErrCSRNotBound{Reason: "issued email SAN is not the account's email"}
		}
	}
	if len(cert.DNSNames) > 0 || len(cert.IPAddresses) > 0 || len(cert.URIs) > 0 {
		return ErrCSRNotBound{Reason: "issued certificate carries a DNS, IP or URI SAN"}
	}
	return nil
}

// withoutRole returns roles with every entry equal to role, and every empty
// entry, removed; roles itself is not changed.
func withoutRole(roles []string, role string) []string {
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		if r != "" && r != role {
			out = append(out, r)
		}
	}
	return out
}

// =============================================================================
// Gap 4 — MFA policy GET + PUT
// =============================================================================

// handleGetMFAPolicy handles GET /api/v1/tenants/{id}/security/mfa-policy.
func (h *AuthFactorHandlers) handleGetMFAPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID := mux.Vars(r)["id"]
	if tenantID == "" {
		h.writeError(w, http.StatusBadRequest, ErrMissingRequiredField{Field: "id"})
		return
	}

	policy := h.getPolicy(tenantID)
	h.writeJSON(w, http.StatusOK, MFAPolicyResponse{
		TenantID:               tenantID,
		RequireMultipleFactors: policy.RequireMultipleFactors,
		MinFactorCount:         policy.MinFactorCount,
	})
}

// handlePutMFAPolicy handles PUT /api/v1/tenants/{id}/security/mfa-policy.
func (h *AuthFactorHandlers) handlePutMFAPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID := mux.Vars(r)["id"]
	if tenantID == "" {
		h.writeError(w, http.StatusBadRequest, ErrMissingRequiredField{Field: "id"})
		return
	}

	var req MFAPolicyUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	if req.MinFactorCount < 0 {
		h.writeError(w, http.StatusBadRequest, ErrMFAPolicyInvalid{Reason: "min_factor_count must be >= 0"})
		return
	}

	h.setPolicy(tenantID, mfaPolicy(req))

	h.writeJSON(w, http.StatusOK, MFAPolicyResponse{
		TenantID:               tenantID,
		RequireMultipleFactors: req.RequireMultipleFactors,
		MinFactorCount:         req.MinFactorCount,
	})
}

// getPolicy returns the stored policy for a tenant, defaulting to
// RequireMultipleFactors=false, MinFactorCount=1.
func (h *AuthFactorHandlers) getPolicy(tenantID string) mfaPolicy {
	h.policyMu.RLock()
	defer h.policyMu.RUnlock()
	if p, ok := h.policies[tenantID]; ok {
		return p
	}
	return mfaPolicy{RequireMultipleFactors: false, MinFactorCount: 1}
}

// setPolicy stores the MFA policy for a tenant.
func (h *AuthFactorHandlers) setPolicy(tenantID string, p mfaPolicy) {
	h.policyMu.Lock()
	defer h.policyMu.Unlock()
	h.policies[tenantID] = p
}

// =============================================================================
// JSON helpers
// =============================================================================

// writeJSON encodes data as JSON and writes it with the given HTTP status code.
func (h *AuthFactorHandlers) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		h.logger.Error("failed to encode JSON response", "error", err)
	}
}

// writeError writes a structured JSON error response.
func (h *AuthFactorHandlers) writeError(w http.ResponseWriter, status int, err error) {
	h.writeJSON(w, status, ErrorResponse{
		Error:     err.Error(),
		Code:      status,
		Timestamp: time.Now().UTC(),
	})
}
