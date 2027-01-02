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

// Package kms implements REST endpoints under /api/v1/kms.
//
// Per project convention every backend service is consumed exclusively
// through the go-quicbaas SDK; the REST handlers never reach into the
// proto/gRPC layer directly. This router takes the four QuicBaaS SDK
// clients (kms, crypto, dek, secrets) wired by the daemon and surfaces
// them under the WebUI's REST URL contract.
package kms

import (
	"net/http"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/internal/routereport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"
	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"
)

const basePath = "/kms"

// KMSRouter wires REST endpoints onto the QuicBaaS SDK clients.
//
// The router applies no session guard of its own: whoever mounts it puts
// the guard in front of the parent router it is given (the webservice
// mounts it behind the admin role and the system-tenant guard).
type KMSRouter struct {
	handlers *Handlers
	router.WebServiceRouter
}

// The service names a route's backing client answers 503 under
// (ErrServiceUnavailable) and RegisterRoutes reports to routereport.
const (
	serviceKeyManagement = "key-management"
	serviceCrypto        = "crypto"
	serviceDEK           = "dek"
	serviceSecrets       = "secrets"
)

// NewKMSRouter constructs a router from the four SDK clients. Any of
// them may be nil; the corresponding handlers will return a service
// unavailable envelope on call.
func NewKMSRouter(
	logger *logging.Logger,
	kms kmsclient.Client,
	crypto cryptoclient.Client,
	dek dekclient.Client,
	secrets secretsclient.Client,
	respWriter response.HttpWriter,
) *KMSRouter {
	return &KMSRouter{
		handlers: NewHandlers(logger, kms, crypto, dek, secrets, respWriter),
	}
}

// RegisterRoutes mounts every KMS endpoint under /api/v1/kms.
//
//	# Key management
//	GET    /api/v1/kms/keys                     - ListKeys
//	POST   /api/v1/kms/keys                     - GenerateKey
//	POST   /api/v1/kms/keys/import              - ImportKey
//	GET    /api/v1/kms/keys/{name}              - GetKey
//	DELETE /api/v1/kms/keys/{name}              - DeleteKey
//	POST   /api/v1/kms/keys/{name}/rotate       - RotateKey
//	POST   /api/v1/kms/keys/{name}/revoke       - RevokeKey
//	PUT    /api/v1/kms/keys/{name}/status       - UpdateKeyStatus
//	GET    /api/v1/kms/keys/{name}/versions     - ListKeyVersions
//	GET    /api/v1/kms/keys/{name}/metadata     - GetKeyMetadata
//	PUT    /api/v1/kms/keys/{name}/metadata     - UpdateKeyMetadata
//	GET    /api/v1/kms/keys/{name}/policy       - GetKeyPolicy
//	PUT    /api/v1/kms/keys/{name}/policy       - SetKeyPolicy
//	GET    /api/v1/kms/algorithms               - ListAlgorithms
//	GET    /api/v1/kms/backend/status           - BackendStatus
//
//	# Crypto operations
//	POST   /api/v1/kms/encrypt/{name}           - Encrypt
//	POST   /api/v1/kms/decrypt/{name}           - Decrypt
//	POST   /api/v1/kms/rewrap                   - Rewrap (key named in the body)
//	POST   /api/v1/kms/batch-encrypt            - Encrypt up to 100 items (key named in the body)
//	POST   /api/v1/kms/batch-decrypt            - Decrypt up to 100 items (key named in the body)
//	POST   /api/v1/kms/sign/{name}              - Sign
//	POST   /api/v1/kms/verify/{name}            - Verify
//	POST   /api/v1/kms/hmac/{name}              - HMAC
//	POST   /api/v1/kms/hmac/{name}/verify       - VerifyHMAC
//	POST   /api/v1/kms/hash                     - Hash
//	POST   /api/v1/kms/random                   - GenerateRandom
//
//	# DEKs
//	GET    /api/v1/kms/deks                     - ListDEKs
//	POST   /api/v1/kms/deks                     - CreateDEK
//	GET    /api/v1/kms/deks/{path:.+}/status    - GetDEKStatus
//	POST   /api/v1/kms/deks/{path:.+}/rotate    - RotateDEK
//	GET    /api/v1/kms/deks/{path:.+}           - GetDEK
//	DELETE /api/v1/kms/deks/{path:.+}           - DeleteDEK
//
//	# Secrets
//	GET    /api/v1/kms/secrets                       - ListSecrets
//	POST   /api/v1/kms/secrets                       - StoreSecret
//	GET    /api/v1/kms/secrets/{name}                - GetSecret
//	DELETE /api/v1/kms/secrets/{name}                - DeleteSecret
//	POST   /api/v1/kms/secrets/{name}/rotate         - RotateSecret
//	POST   /api/v1/kms/secrets/{name}/rollback       - RollbackSecret
//	PUT    /api/v1/kms/secrets/{name}/status         - UpdateSecretStatus
//	GET    /api/v1/kms/secrets/{name}/versions       - ListSecretVersions
//	GET    /api/v1/kms/secrets/{name}/versions/{ver} - GetSecretVersion
//	GET    /api/v1/kms/secrets/{name}/policy         - GetRotationPolicy
//	PUT    /api/v1/kms/secrets/{name}/policy         - SetRotationPolicy
//
// When the webservice mounts the router (routereport.Mount, internal to
// pkg/webservice/v1), each route whose backing SDK client is nil is
// reported to it while it is mounted, so its capability listing reports
// the route disabled; the router keeps no record of the routes it mounted.
func (r *KMSRouter) RegisterRoutes(parent *mux.Router) {
	unavailable := routereport.For(parent)
	sr := parent.PathPrefix(basePath).Subrouter()
	// Secret paths and DEK paths contain slashes ("db/password"), which a
	// client sends escaped as %2F. Matching on the encoded path keeps such a
	// name inside its single {name} or {path} segment; the handlers unescape
	// the variable (Handlers.pathVar).
	sr.UseEncodedPath()
	// handle mounts one route and reports it unavailable when the SDK
	// client behind it is nil (its handler answers 503).
	handle := func(service string, configured bool) func(path string, fn http.HandlerFunc, method string) {
		return func(path string, fn http.HandlerFunc, method string) {
			route := sr.HandleFunc(path, fn).Methods(method)
			if !configured && unavailable != nil {
				unavailable(service, route)
			}
		}
	}
	h := r.handlers

	// Keys
	keys := handle(serviceKeyManagement, h.kms != nil)
	keys("/keys/import", h.ImportKey, "POST")
	keys("/keys", h.GenerateKey, "POST")
	keys("/keys", h.ListKeys, "GET")
	keys("/keys/{name}", h.GetKey, "GET")
	keys("/keys/{name}", h.DeleteKey, "DELETE")
	keys("/keys/{name}/rotate", h.RotateKey, "POST")
	keys("/keys/{name}/revoke", h.RevokeKey, "POST")
	keys("/keys/{name}/status", h.UpdateKeyStatus, "PUT")
	keys("/keys/{name}/versions", h.ListKeyVersions, "GET")
	keys("/keys/{name}/metadata", h.GetKeyMetadata, "GET")
	keys("/keys/{name}/metadata", h.UpdateKeyMetadata, "PUT")
	keys("/keys/{name}/policy", h.GetKeyPolicy, "GET")
	keys("/keys/{name}/policy", h.SetKeyPolicy, "PUT")
	keys("/algorithms", h.ListAlgorithms, "GET")
	keys("/backend/status", h.BackendStatus, "GET")

	// Crypto
	crypto := handle(serviceCrypto, h.crypto != nil)
	crypto("/encrypt/{name}", h.Encrypt, "POST")
	crypto("/decrypt/{name}", h.Decrypt, "POST")
	crypto("/rewrap", h.Rewrap, "POST")
	crypto("/batch-encrypt", h.BatchEncrypt, "POST")
	crypto("/batch-decrypt", h.BatchDecrypt, "POST")
	crypto("/sign/{name}", h.Sign, "POST")
	crypto("/verify/{name}", h.Verify, "POST")
	crypto("/hmac/{name}/verify", h.VerifyHMAC, "POST")
	crypto("/hmac/{name}", h.HMAC, "POST")
	crypto("/hash", h.Hash, "POST")
	crypto("/random", h.GenerateRandom, "POST")

	// Data keys: minted and returned, never stored (stored DEKs are /deks)
	crypto("/data-keys", h.GenerateDataKey, "POST")
	crypto("/data-keys/wrapped", h.GenerateWrappedDataKey, "POST")

	// DEKs
	deks := handle(serviceDEK, h.dek != nil)
	deks("/deks", h.CreateDEK, "POST")
	deks("/deks", h.ListDEKs, "GET")
	deks("/deks/{path:.+}/status", h.GetDEKStatus, "GET")
	deks("/deks/{path:.+}/rotate", h.RotateDEK, "POST")
	deks("/deks/{path:.+}", h.GetDEK, "GET")
	deks("/deks/{path:.+}", h.DeleteDEK, "DELETE")

	// Secrets
	secrets := handle(serviceSecrets, h.secrets != nil)
	secrets("/secrets", h.StoreSecret, "POST")
	secrets("/secrets", h.ListSecrets, "GET")
	secrets("/secrets/{name}/versions/{version}", h.GetSecretVersion, "GET")
	secrets("/secrets/{name}/versions", h.ListSecretVersions, "GET")
	secrets("/secrets/{name}/rotate", h.RotateSecret, "POST")
	secrets("/secrets/{name}/rollback", h.RollbackSecret, "POST")
	secrets("/secrets/{name}/status", h.UpdateSecretStatus, "PUT")
	secrets("/secrets/{name}/policy", h.SetRotationPolicy, "PUT")
	secrets("/secrets/{name}/policy", h.GetRotationPolicy, "GET")
	secrets("/secrets/{name}", h.GetSecret, "GET")
	secrets("/secrets/{name}", h.DeleteSecret, "DELETE")
}
