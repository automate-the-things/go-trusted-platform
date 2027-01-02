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

package vtpm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

// describedError has its own text and the class of its cause.
type describedError struct {
	text  string
	cause error
}

func (e describedError) Error() string { return e.text }

func (e describedError) Unwrap() error { return e.cause }

// TestValidateBundle_NotRunIsAnError names the bundle with a word that a text
// match would take for another class of error.
func TestValidateBundle_NotRunIsAnError(t *testing.T) {
	const storePath = "/srv/store/bundles"
	cases := map[string]struct {
		err    error
		status int
	}{
		"absent": {vtpm.ErrBundleNotFound{ID: "invalid-1"}, http.StatusNotFound},
		"manifest does not read": {
			vtpm.ErrBundleUnreadable{ID: "invalid-1", Cause: vtpm.ErrInvalidManifest{Reason: "open " + storePath}},
			http.StatusInternalServerError,
		},
		"store does not read": {&os.PathError{Op: "open", Path: storePath, Err: os.ErrPermission}, http.StatusInternalServerError},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			handlers, writer := newTestHandlers(&mockVTPMService{
				validateBundleFn: func(context.Context, string) error { return tc.err },
			})
			req := createRequestWithVars(http.MethodPost, "/api/v1/vtpm/bundles/invalid-1/validate", nil, map[string]string{"id": "invalid-1"})
			rec := httptest.NewRecorder()

			handlers.ValidateBundle(rec, req)

			assert.Equal(t, tc.status, writer.lastStatus)
			assert.NotContains(t, rec.Body.String(), storePath)
		})
	}
}
