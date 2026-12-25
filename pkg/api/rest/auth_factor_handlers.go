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
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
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

// ErrCertIssueFailed is returned when CSR signing fails.
type ErrCertIssueFailed struct{ Reason string }

func (e ErrCertIssueFailed) Error() string { return "certificate issuance failed: " + e.Reason }

// ErrCSRSubjectInvalid is returned when the certificate request does not
// name exactly the path user in the caller's tenant: one common name equal to
// the user id, one organizational unit equal to the caller's tenant, no other
// subject attribute and no subject alternative name.
type ErrCSRSubjectInvalid struct{ Reason string }

func (e ErrCSRSubjectInvalid) Error() string { return "invalid csr subject: " + e.Reason }

// errAuthFactorRoleListing is returned by listAllRoles when the caller's
// tenant roles cannot be listed completely; its caller logs it and refuses.
type errAuthFactorRoleListing struct{ Reason string }

func (e errAuthFactorRoleListing) Error() string { return "role listing failed: " + e.Reason }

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

	// authFactorRolePageSize is the page size a role listing asks for. A last
	// page that holds fewer roles proves the listing complete only when the
	// backend reports no total.
	authFactorRolePageSize = 100

	// authFactorSelfRole is go-qrdb's built-in user role: it carries
	// authfactor:enroll for the caller's own user id only.
	authFactorSelfRole = "user"
)

// AuthFactorPEP is the IAM decision point the auth-factor handlers ask
// before issuing a certificate; quicbaassdk.IAMPEPClient satisfies it.
type AuthFactorPEP interface {
	Check(ctx context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error)
}

// AuthFactorDirectory is the IAM directory the auth-factor handlers read
// before issuing a certificate for a user other than the caller: the
// target user must be a user of the caller's tenant, and the caller's role
// values are resolved against the tenant's roles. The REST IAM adapter
// (restiam.QuicBaaSIAMAdapter) satisfies it.
type AuthFactorDirectory interface {
	GetUser(ctx context.Context, tenantID, userID string) (*sdkiam.User, error)
	ListRoles(ctx context.Context, tenantID string, req *sdkiam.ListRolesRequest) (*sdkiam.ListRolesResponse, error)
}

// AuthFactorRoleFinder is an optional capability of an AuthFactorDirectory:
// it looks the roles of a tenant up directly, so a role value is resolved
// without a listing that a backend may cut short. FindRoles returns every
// role of tenantID, system roles included, whose id or name equals value
// (none, with a nil error, when no role matches); any other failure is an
// error. A directory without it is read through ListRoles.
type AuthFactorRoleFinder interface {
	FindRoles(ctx context.Context, tenantID, value string) ([]sdkiam.Role, error)
}

// authFactorReservedRoleNames are the names of the built-in roles that carry
// authfactor:enroll; a role that is not a system role but carries one of
// them grants nothing for another user.
var authFactorReservedRoleNames = map[string]bool{
	authFactorSelfRole: true,
	"admin":            true,
	"so":               true,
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

	// authorization of certificate issuance: the IAM PEP and the
	// resolver of the request's authenticated principal (SetAuthorization).
	authMu    sync.RWMutex
	pep       AuthFactorPEP
	principal AuthFactorPrincipalResolver
	directory AuthFactorDirectory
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

// SetDirectory wires the IAM directory that enrolment for another user is
// checked against (AuthFactorDirectory). Without one, enrolment for any user
// but the caller is refused. Safe to call while requests are served.
func (h *AuthFactorHandlers) SetDirectory(dir AuthFactorDirectory) {
	h.authMu.Lock()
	defer h.authMu.Unlock()
	h.directory = dir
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
// presents.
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

	// Authorization: the IAM PEP decides for the authenticated principal.
	// The principal is resolved once: the same one is authorized here and
	// names the tenant the certificate request is checked against below.
	principal, ok := h.callerAuthorized(r, userID)
	if !ok {
		h.writeError(w, http.StatusForbidden, ErrForbiddenUserID{})
		return
	}

	var req IssueMTLSCertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	if req.CSRPEM == "" {
		h.writeError(w, http.StatusBadRequest, ErrCSRRequired{})
		return
	}

	// Validate that the payload is a PEM-encoded certificate request.
	block, _ := pem.Decode([]byte(req.CSRPEM))
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		h.writeError(w, http.StatusBadRequest, ErrInvalidCSRPEM{Reason: "PEM block not found or not a CERTIFICATE REQUEST"})
		return
	}
	// The certificate names the path user in the caller's tenant and
	// nothing else: the CA signs the subject as sent, and the tenant of a
	// client certificate is read from its organizational unit, so a request
	// naming another user or tenant is refused here.
	if err := checkCSRSubject(block.Bytes, userID, principal.TenantID); err != nil {
		h.logger.Warn("auth-factor certificate request refused", "user_id", userID, "error", err)
		h.writeError(w, http.StatusBadRequest, err)
		return
	}
	// Sign exactly the request checked above, not what follows it.
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: block.Bytes})

	// Sign with EKU=clientAuth profile. The platform CA's "client" profile
	// sets x509.ExtKeyUsageClientAuth by convention.
	opts := &quicbaasca.SignOptions{
		Profile:      "client",
		ValidityDays: 365,
	}
	cert, err := ca.SignCSR(r.Context(), csrPEM, opts)
	if err != nil {
		h.logger.Error("CSR signing failed", "user_id", userID, "error", err)
		h.writeError(w, http.StatusBadRequest, ErrCertIssueFailed{Reason: err.Error()})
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

// callerAuthorized resolves the request's principal once and returns it
// with true when the IAM PEP grants the request's
// authenticated principal action AuthFactorEnrollAction on resource
// AuthFactorResource for the enrolment of userID's certificate. For the
// caller's own user id the PEP decides on all its roles, with no directory
// lookup. For any other user id:
//   - the directory must hold userID as a user of the caller's tenant
//     (targetInCallerTenant);
//   - the PEP decides on the caller's roles without authFactorSelfRole,
//     matched by name and by role id against the tenant's roles
//     (otherUserEnrollRoles), so a caller that holds the permission through
//     that role alone is refused (an administrator holds it through admin or
//     so).
//
// A request with no principal, no PEP wired, a lookup fault, a PEP error or
// a denial is refused; client-certificate names grant nothing.
func (h *AuthFactorHandlers) callerAuthorized(r *http.Request, userID string) (AuthFactorPrincipal, bool) {
	h.authMu.RLock()
	pep, resolve, dir := h.pep, h.principal, h.directory
	h.authMu.RUnlock()
	if pep == nil || resolve == nil {
		return AuthFactorPrincipal{}, false
	}
	principal, ok := resolve(r)
	if !ok || principal.Subject == "" || userID == "" {
		return AuthFactorPrincipal{}, false
	}
	if !h.principalAuthorized(r.Context(), pep, dir, principal, userID) {
		return AuthFactorPrincipal{}, false
	}
	return principal, true
}

// principalAuthorized asks the IAM PEP whether the resolved principal may
// enrol a factor for userID; for another user the target must be in the
// caller's tenant and the grant must come through a role other than user.
func (h *AuthFactorHandlers) principalAuthorized(parent context.Context, pep AuthFactorPEP, dir AuthFactorDirectory, principal AuthFactorPrincipal, userID string) bool {
	ctx, cancel := context.WithTimeout(parent, authFactorPEPTimeout)
	defer cancel()
	roles := principal.Roles
	if userID != principal.Subject {
		// Another user's factor: the grant must come through a role other
		// than user, which carries the permission for the caller alone.
		roles = withoutRole(principal.Roles, authFactorSelfRole)
		if len(roles) == 0 {
			h.logger.Warn("auth-factor enrolment for another user refused: the caller holds no role but user",
				"user_id", userID, "subject", principal.Subject)
			return false
		}
		if !h.targetInCallerTenant(ctx, dir, principal, userID) {
			return false
		}
		var ok bool
		if roles, ok = h.otherUserEnrollRoles(ctx, dir, principal, roles, userID); !ok {
			return false
		}
	}
	resp, err := pep.Check(ctx, &sdkiam.CheckRequest{
		Subject: sdkiam.CheckSubject{
			ID:       principal.Subject,
			TenantID: principal.TenantID,
			Roles:    roles,
		},
		Action:   AuthFactorEnrollAction,
		Resource: AuthFactorResource,
		TenantID: principal.TenantID,
	})
	if err != nil {
		h.logger.Warn("auth-factor IAM check failed", "user_id", userID, "subject", principal.Subject, "error", err)
		return false
	}
	return resp != nil && resp.Allowed
}

// targetInCallerTenant reports whether dir holds userID as a user of the
// principal's tenant. No directory, a caller with no tenant, a miss, a
// lookup fault or a user of another tenant is false, logged with the cause.
func (h *AuthFactorHandlers) targetInCallerTenant(ctx context.Context, dir AuthFactorDirectory, principal AuthFactorPrincipal, userID string) bool {
	refuse := func(cause string, args ...any) bool {
		h.logger.Warn("auth-factor enrolment for another user refused: "+cause,
			append([]any{"user_id", userID, "subject", principal.Subject, "tenant_id", principal.TenantID}, args...)...)
		return false
	}
	if dir == nil {
		return refuse("no IAM directory is wired")
	}
	if principal.TenantID == "" {
		return refuse("the caller has no tenant")
	}
	user, err := dir.GetUser(ctx, principal.TenantID, userID)
	switch {
	case err != nil && sdkerrors.IsNotFound(err):
		return refuse("the user is not in the caller's tenant", "error", err)
	case err != nil:
		return refuse("the user lookup failed", "error", err)
	case user == nil:
		return refuse("the user lookup returned no user")
	case user.ID != userID || user.TenantID != principal.TenantID:
		return refuse("the user lookup returned another user or tenant",
			"found_user_id", user.ID, "found_tenant_id", user.TenantID)
	}
	return true
}

// otherUserEnrollRoles returns the caller's role values that may grant
// enrolment for another user: each value is matched to the tenant's roles
// (system roles included) by id or name and dropped when it matches no role,
// the system role authFactorSelfRole, or a role that is not a system role
// but carries a reserved built-in name (authFactorReservedRoleNames). It is
// false, logged, on a listing fault or when no value is left.
func (h *AuthFactorHandlers) otherUserEnrollRoles(ctx context.Context, dir AuthFactorDirectory, principal AuthFactorPrincipal, values []string, userID string) ([]string, bool) {
	refuse := func(err error) ([]string, bool) {
		h.logger.Warn("auth-factor enrolment for another user refused: the role lookup failed",
			"user_id", userID, "subject", principal.Subject, "tenant_id", principal.TenantID, "error", err)
		return nil, false
	}
	// A direct lookup when the directory has one; otherwise the listing,
	// read only when it is provably complete.
	finder, direct := dir.(AuthFactorRoleFinder)
	var known []sdkiam.Role
	if !direct {
		var err error
		if known, err = listAllRoles(ctx, dir, principal.TenantID); err != nil {
			return refuse(err)
		}
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		matches := known
		if direct {
			var err error
			if matches, err = finder.FindRoles(ctx, principal.TenantID, v); err != nil {
				return refuse(err)
			}
		}
		if enrollRoleUsable(v, matches) {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		h.logger.Warn("auth-factor enrolment for another user refused: no role of the caller resolves to one that may enrol another user",
			"user_id", userID, "subject", principal.Subject, "tenant_id", principal.TenantID)
		return nil, false
	}
	return out, true
}

// enrollRoleUsable reports whether role value names, by id or name, at least
// one of roles and none that is the system role authFactorSelfRole or a
// non-system role carrying a reserved built-in name.
func enrollRoleUsable(value string, roles []sdkiam.Role) bool {
	matched := false
	for i := range roles {
		role := &roles[i]
		if role.ID != value && role.Name != value {
			continue
		}
		matched = true
		if role.IsSystem && role.Name == authFactorSelfRole {
			return false
		}
		if !role.IsSystem && authFactorReservedRoleNames[role.Name] {
			return false
		}
	}
	return matched
}

// listAllRoles lists every role of tenantID, system roles included, following
// every page. A last page (no next page token) ends the listing only when
// the reported total equals the distinct role IDs collected or, with no total
// reported, when it holds fewer roles than authFactorRolePageSize: a role that
// a backend leaves out must not read as absent. A listing error,
// a nil page, a repeated page token, a page that says more follow with no
// token, or a last page that does not prove the listing complete is an error.
// Distinct page tokens are followed until the listing ends: the repeated-token
// check and the deadline of ctx (authFactorPEPTimeout) bound it.
func listAllRoles(ctx context.Context, dir AuthFactorDirectory, tenantID string) ([]sdkiam.Role, error) {
	var all []sdkiam.Role
	token := ""
	seen := map[string]bool{}
	ids := map[string]bool{}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := dir.ListRoles(ctx, tenantID, &sdkiam.ListRolesRequest{
			PageSize:      authFactorRolePageSize,
			PageToken:     token,
			IncludeSystem: true,
		})
		if err != nil {
			return nil, err
		}
		if resp == nil {
			return nil, errAuthFactorRoleListing{Reason: "no page returned"}
		}
		all = append(all, resp.Roles...)
		for i := range resp.Roles {
			ids[resp.Roles[i].ID] = true
		}
		next := resp.Pagination.NextPageToken
		if next == "" {
			if resp.Pagination.HasMore {
				return nil, errAuthFactorRoleListing{Reason: "more pages with no next page token"}
			}
			if total := resp.Pagination.TotalCount; total > 0 {
				if total != len(ids) {
					return nil, errAuthFactorRoleListing{Reason: fmt.Sprintf("the reported total is %d but %d distinct roles were read", total, len(ids))}
				}
				return all, nil
			}
			if len(resp.Roles) < authFactorRolePageSize {
				return all, nil
			}
			return nil, errAuthFactorRoleListing{Reason: "a full last page with no next page token and no total: the listing may be cut short"}
		}
		if seen[next] {
			return nil, errAuthFactorRoleListing{Reason: "the page token " + next + " repeated"}
		}
		seen[next] = true
		token = next
	}
}

// oidCommonName, oidOrganizationalUnit and oidSubjectAltName are the X.509
// attributes and extension a certificate request is checked for
// (checkCSRSubject).
var (
	oidCommonName         = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidOrganizationalUnit = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidSubjectAltName     = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// checkCSRSubject parses the DER certificate request der, checks its
// signature and returns ErrCSRSubjectInvalid unless its subject holds exactly
// one common name, equal to userID, exactly one organizational unit, equal to
// tenantID (the tenant MTLSAdapter.ExtractTenant reads), and no other
// attribute, and it requests no subject alternative name of any kind. An
// empty tenantID is refused.
func checkCSRSubject(der []byte, userID, tenantID string) error {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return ErrInvalidCSRPEM{Reason: err.Error()}
	}
	if err := csr.CheckSignature(); err != nil {
		return ErrInvalidCSRPEM{Reason: "signature: " + err.Error()}
	}
	if tenantID == "" {
		return ErrCSRSubjectInvalid{Reason: "the caller has no tenant"}
	}
	// Names holds every attribute of every relative distinguished name, so
	// a repeated or multi-valued attribute is counted.
	var names, units []string
	for _, attr := range csr.Subject.Names {
		v, _ := attr.Value.(string)
		switch {
		case attr.Type.Equal(oidCommonName):
			names = append(names, v)
		case attr.Type.Equal(oidOrganizationalUnit):
			units = append(units, v)
		default:
			return ErrCSRSubjectInvalid{Reason: "the subject attribute " + attr.Type.String() + " is not allowed"}
		}
	}
	switch {
	case len(names) != 1:
		return ErrCSRSubjectInvalid{Reason: "the subject must carry exactly one common name, the user id"}
	case names[0] != userID:
		return ErrCSRSubjectInvalid{Reason: "the common name " + names[0] + " is not the user id " + userID}
	case len(units) != 1:
		return ErrCSRSubjectInvalid{Reason: "the subject must carry exactly one organizational unit, the caller's tenant"}
	case units[0] != tenantID:
		return ErrCSRSubjectInvalid{Reason: "the organizational unit " + units[0] + " is not the caller's tenant " + tenantID}
	}
	for _, ext := range csr.Extensions {
		if ext.Id.Equal(oidSubjectAltName) {
			return ErrCSRSubjectInvalid{Reason: "a subject alternative name is not allowed"}
		}
	}
	if len(csr.DNSNames)+len(csr.EmailAddresses)+len(csr.IPAddresses)+len(csr.URIs) > 0 {
		return ErrCSRSubjectInvalid{Reason: "a subject alternative name is not allowed"}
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
