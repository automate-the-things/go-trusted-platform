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

package protorest_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
)

// errBodyRead is the failure a broken request body reports.
type errBodyRead struct{}

func (errBodyRead) Error() string { return "body read failed" }

func TestErrorTypes_UnwrapAndNilCause(t *testing.T) {
	cause := errBodyRead{}
	tests := []struct {
		name    string
		err     error
		wantMsg string
	}{
		{name: "read body", err: &protorest.ErrReadBodyFailed{Cause: cause}, wantMsg: "failed to read request body: body read failed"},
		{name: "invalid json", err: &protorest.ErrInvalidJSON{Cause: cause}, wantMsg: "invalid request body: body read failed"},
		{name: "marshal", err: &protorest.ErrMarshalFailed{Cause: cause}, wantMsg: "failed to encode response: body read failed"},
		{name: "query", err: &protorest.ErrInvalidQuery{Name: "a", Value: "b", Cause: cause}, wantMsg: `invalid query parameter "a" ("b"): body read failed`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.wantMsg, tt.err.Error())
			assert.ErrorIs(t, tt.err, cause)
			assert.Equal(t, cause, errors.Unwrap(tt.err))
		})
	}

	assert.Equal(t, "failed to encode response", (&protorest.ErrMarshalFailed{}).Error())
	assert.NoError(t, errors.Unwrap(&protorest.ErrMarshalFailed{}))
}
