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

package daemon

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// maxKMSKeySpecBodyBytes caps the body serveKMSKeySpec reads to choose the
// contract that answers a generate or import.
const maxKMSKeySpecBodyBytes = 1 << 20

// serveKMSKeySpec gives the KMS router's generate and import routes their two
// request forms (docs/kms/api.md). A body with a key_spec is the platform
// contract: the KMS handlers answer it, with the key and its metadata. Any
// other body is the SDK REST client's flat form and passes to the router.
//
// It is a middleware behind the router's scope guard, so both forms need the
// same permission and run in the caller's tenant, and no body is read for a
// caller the guard refuses.
func (s *RESTServer) serveKMSKeySpec(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serve := s.kmsKeySpecHandler(r)
		if serve == nil || r.Body == nil {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxKMSKeySpecBodyBytes))
		if err != nil {
			response.NewResponseWriter(logging.NewFromSlog(s.logger), nil).
				Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if !hasKMSKeySpec(body) {
			next.ServeHTTP(w, r)
			return
		}
		serve(w, r)
	})
}

// kmsKeySpecHandler returns the KMS handler that answers r's route for a
// key_spec body, or nil when the route has one form only or no KMS handlers
// are mounted.
func (s *RESTServer) kmsKeySpecHandler(r *http.Request) http.HandlerFunc {
	if s.kmsHandlers == nil || r.Method != http.MethodPost {
		return nil
	}
	switch restRouteTemplate(r) {
	case restBasePath + "/kms/keys":
		return s.kmsHandlers.GenerateKey
	case restBasePath + "/kms/keys/import":
		return s.kmsHandlers.ImportKey
	default:
		return nil
	}
}

// hasKMSKeySpec reports whether body is a JSON object with a key_spec member.
// A body that is not one is left to the router, which answers its 400.
// serveKMSRewrap answers the KMS router's rewrap route with the platform KMS
// handlers when they are mounted. The router's own handler rewraps under one
// key only; the daemon also moves a ciphertext to another key
// (docs/kms/api.md). Like serveKMSKeySpec it runs behind the router's scope
// guard.
func (s *RESTServer) serveKMSRewrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.kmsHandlers != nil && r.Method == http.MethodPost && restRouteTemplate(r) == restBasePath+"/kms/rewrap" {
			s.kmsHandlers.Rewrap(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func hasKMSKeySpec(body []byte) bool {
	var form struct {
		KeySpec json.RawMessage `json:"key_spec"`
	}
	return json.Unmarshal(body, &form) == nil && form.KeySpec != nil
}
