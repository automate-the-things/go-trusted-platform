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

package kms

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestErrors964_MessagesAndCauses(t *testing.T) {
	cause := errors.New("cause")
	cases := []struct {
		err  error
		want string
	}{
		{ErrAlgorithmsFailed{Err: cause}, "failed to list supported algorithms: cause"},
		{ErrKMSStatusFailed{Err: cause}, "failed to get KMS status: cause"},
		{ErrInvalidSecretValue{Err: cause}, "--value is not valid base64: cause"},
		{&WrappedError{Msg: "context", Err: cause}, "context: cause"},
	}
	for _, tc := range cases {
		assert.EqualError(t, tc.err, tc.want)
		assert.ErrorIs(t, tc.err, cause)
	}
	assert.EqualError(t, ErrDEKStatusEmpty{Path: "/t/a"}, "dek status /t/a: the DEK service returned no DEK metadata")
	assert.Contains(t, ErrKeyVersionOutOfRange{Version: 9}.Error(), "key version 9 is out of range")
}
