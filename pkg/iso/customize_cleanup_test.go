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

package iso

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The test of this file checks what the customizer removes when it is done.

func TestCustomizer_Cleanup(t *testing.T) {
	t.Run("cleanup removes temp directories", func(t *testing.T) {
		tmpDir := t.TempDir()

		// Create the directories that cleanup should remove
		initramfsTmpDir := filepath.Join(tmpDir, "initramfs-tmp")
		verifyDir := filepath.Join(tmpDir, "verify-initramfs")
		require.NoError(t, os.MkdirAll(initramfsTmpDir, 0755))
		require.NoError(t, os.MkdirAll(verifyDir, 0755))

		// Put some files in them
		require.NoError(t, os.WriteFile(filepath.Join(initramfsTmpDir, "temp.txt"), []byte("temp"), 0644))
		require.NoError(t, os.WriteFile(filepath.Join(verifyDir, "verify.txt"), []byte("verify"), 0644))

		config := &PlatformISOConfig{
			Directories: DirectoryConfig{
				Work:    tmpDir,
				Overlay: filepath.Join(tmpDir, "overlay"),
			},
		}

		c := NewCustomizer(config, nil)
		err := c.cleanup()
		require.NoError(t, err)

		// Verify directories were removed
		_, err = os.Stat(initramfsTmpDir)
		assert.True(t, os.IsNotExist(err), "initramfs-tmp should be removed")

		_, err = os.Stat(verifyDir)
		assert.True(t, os.IsNotExist(err), "verify-initramfs should be removed")
	})

	t.Run("cleanup succeeds when directories do not exist", func(t *testing.T) {
		tmpDir := t.TempDir()

		config := &PlatformISOConfig{
			Directories: DirectoryConfig{
				Work:    tmpDir,
				Overlay: filepath.Join(tmpDir, "overlay"),
			},
		}

		c := NewCustomizer(config, nil)
		err := c.cleanup()
		assert.NoError(t, err)
	})
}
