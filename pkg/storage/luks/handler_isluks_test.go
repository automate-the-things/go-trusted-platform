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

package luks

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	goluks "github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCryptsetupHandlerIsLUKS_UnreadableIsAnError keeps "cannot tell" apart
// from "is not LUKS": the installer formats the device on the second answer.
func TestCryptsetupHandlerIsLUKS_UnreadableIsAnError(t *testing.T) {
	handler, err := NewCryptsetupHandlerImpl(nil, nil)
	require.NoError(t, err)
	ctx := context.Background()

	t.Run("a path that is no device", func(t *testing.T) {
		isLUKS, err := handler.IsLUKS(ctx, t.TempDir())
		require.ErrorIs(t, err, goluks.ErrInvalidPath)
		assert.False(t, isLUKS)
	})

	// Reading /proc/self/mem at offset 0 fails with EIO for every uid.
	t.Run("a device whose read fails", func(t *testing.T) {
		isLUKS, err := handler.IsLUKS(ctx, "/proc/self/mem")
		require.ErrorIs(t, err, syscall.EIO)
		assert.False(t, isLUKS)
	})

	for name, size := range map[string]int{"blank": 1 << 16, "too short for a header": 16, "empty": 0} {
		t.Run(name+" is not LUKS", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "device.img")
			require.NoError(t, os.WriteFile(path, make([]byte, size), 0o600))
			isLUKS, err := handler.IsLUKS(ctx, path)
			require.NoError(t, err)
			assert.False(t, isLUKS)
		})
	}
}
