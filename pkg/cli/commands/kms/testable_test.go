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

func TestTestableErrors(t *testing.T) {
	t.Run("ErrKeyGenerationFailed with error", func(t *testing.T) {
		err := ErrKeyGenerationFailed{KeyID: "key-1", Err: errors.New("gen failed")}
		assert.Contains(t, err.Error(), "key-1")
		assert.Contains(t, err.Error(), "gen failed")
	})

	t.Run("ErrKeyGenerationFailed without error", func(t *testing.T) {
		err := ErrKeyGenerationFailed{KeyID: "key-1"}
		assert.Contains(t, err.Error(), "key-1")
		assert.NotContains(t, err.Error(), "<nil>")
	})

	t.Run("ErrKeyGetFailed with error", func(t *testing.T) {
		err := ErrKeyGetFailed{KeyID: "key-2", Err: errors.New("not found")}
		assert.Contains(t, err.Error(), "key-2")
		assert.Contains(t, err.Error(), "not found")
	})

	t.Run("ErrKeyGetFailed without error", func(t *testing.T) {
		err := ErrKeyGetFailed{KeyID: "key-2"}
		assert.Contains(t, err.Error(), "key-2")
	})

	t.Run("ErrKeyListFailed with error", func(t *testing.T) {
		err := ErrKeyListFailed{Err: errors.New("list failed")}
		assert.Contains(t, err.Error(), "list failed")
	})

	t.Run("ErrKeyListFailed without error", func(t *testing.T) {
		err := ErrKeyListFailed{}
		assert.Contains(t, err.Error(), "failed to list keys")
	})

	t.Run("ErrKeyDeleteFailed with error", func(t *testing.T) {
		err := ErrKeyDeleteFailed{KeyID: "key-3", Err: errors.New("delete failed")}
		assert.Contains(t, err.Error(), "key-3")
		assert.Contains(t, err.Error(), "delete failed")
	})

	t.Run("ErrKeyDeleteFailed without error", func(t *testing.T) {
		err := ErrKeyDeleteFailed{KeyID: "key-3"}
		assert.Contains(t, err.Error(), "key-3")
	})

	t.Run("ErrKeyRotateFailed with error", func(t *testing.T) {
		err := ErrKeyRotateFailed{KeyID: "key-4", Err: errors.New("rotate failed")}
		assert.Contains(t, err.Error(), "key-4")
		assert.Contains(t, err.Error(), "rotate failed")
	})

	t.Run("ErrKeyRotateFailed without error", func(t *testing.T) {
		err := ErrKeyRotateFailed{KeyID: "key-4"}
		assert.Contains(t, err.Error(), "key-4")
	})

	t.Run("ErrTestableNotImplemented", func(t *testing.T) {
		err := ErrTestableNotImplemented{Function: "runKeyGenerate"}
		assert.Contains(t, err.Error(), "runKeyGenerate")
		assert.Contains(t, err.Error(), "not implemented")
	})
}
