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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadInputData(t *testing.T) {
	t.Run("read from file", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "input.dat")
		require.NoError(t, os.WriteFile(tmpFile, []byte("test data"), 0600))

		data, err := readInputData(tmpFile)
		require.NoError(t, err)
		assert.Equal(t, []byte("test data"), data)
	})

	t.Run("file not found", func(t *testing.T) {
		_, err := readInputData("/nonexistent/path/file.dat")
		require.Error(t, err)
		assert.IsType(t, ErrInvalidInputFile{}, err)
	})
}

func TestWriteOutputData(t *testing.T) {
	t.Run("write to file", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "output.dat")
		err := writeOutputData(tmpFile, []byte("output data"), false)
		require.NoError(t, err)

		data, readErr := os.ReadFile(tmpFile)
		require.NoError(t, readErr)
		assert.Equal(t, []byte("output data"), data)
	})

	t.Run("write base64 to file", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "output.b64")
		err := writeOutputData(tmpFile, []byte("hello"), true)
		require.NoError(t, err)

		data, readErr := os.ReadFile(tmpFile)
		require.NoError(t, readErr)
		assert.Equal(t, "aGVsbG8=", string(data))
	})

	t.Run("write to invalid path", func(t *testing.T) {
		err := writeOutputData("/nonexistent/dir/file.dat", []byte("data"), false)
		require.Error(t, err)
		assert.IsType(t, ErrInvalidOutputFile{}, err)
	})
}
