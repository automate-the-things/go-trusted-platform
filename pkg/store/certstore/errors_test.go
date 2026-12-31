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

package certstore

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCov964WrappedError_ErrorsIsReachesCause(t *testing.T) {
	cause := errors.New("root cause")
	err := error(&WrappedError{Msg: "certstore: context", Err: cause})

	assert.ErrorIs(t, err, cause)
	assert.Equal(t, "certstore: context: root cause", err.Error())
	assert.NotErrorIs(t, err, ErrInvalidPEM)
}
