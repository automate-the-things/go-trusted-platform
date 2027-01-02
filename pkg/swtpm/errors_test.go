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

package swtpm

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWrappedError_MessageAndCause(t *testing.T) {
	cause := &MessageError{Msg: "disk full"}
	err := &WrappedError{Msg: "failed to write", Err: cause}

	assert.Equal(t, "failed to write: disk full", err.Error())
	var got *MessageError
	require.ErrorAs(t, err, &got)
	assert.Same(t, cause, got)
}
