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

package rest

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

func TestHandleValidateBundle_NotRunIsAnError(t *testing.T) {
	const storePath = "/srv/store/bundles"
	cases := map[string]struct {
		err    error
		status int
	}{
		"absent": {
			&vtpm.WrappedError{Msg: "open " + storePath, Err: vtpm.ErrBundleNotFound{ID: "b1"}},
			http.StatusNotFound,
		},
		"manifest does not read": {
			vtpm.ErrBundleUnreadable{ID: "b1", Cause: vtpm.ErrInvalidManifest{Reason: "open " + storePath}},
			http.StatusInternalServerError,
		},
		"store does not read": {
			&os.PathError{Op: "open", Path: storePath, Err: os.ErrPermission},
			http.StatusInternalServerError,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			svc := newMockVTPMService()
			svc.validateBundleErr = tc.err
			_, router := setupVTPMTestHandler(svc)
			rec := httptest.NewRecorder()

			router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/vtpm/bundles/b1/validate", nil))

			assert.Equal(t, tc.status, rec.Code)
			assert.NotContains(t, rec.Body.String(), storePath)
		})
	}
}
