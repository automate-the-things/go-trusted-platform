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

	"github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check the installer and initrd configuration files the
// customizer writes.

func TestCustomizer_WriteInstallerConfig(t *testing.T) {
	tmpDir := t.TempDir()
	overlayDir := filepath.Join(tmpDir, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0755))

	config := &PlatformISOConfig{
		Directories: DirectoryConfig{
			Overlay: overlayDir,
			Work:    tmpDir,
		},
		RootFS: RootFSConfig{
			Type: "lvm",
		},
	}

	c := NewCustomizer(config, logging.DefaultLogger())

	t.Run("write to valid path", func(t *testing.T) {
		configPath := filepath.Join(tmpDir, "test-config.yaml")
		installConfig := &installer.Config{
			Debug: true,
		}

		err := c.writeInstallerConfig(installConfig, configPath)
		require.NoError(t, err)

		data, err := os.ReadFile(configPath)
		require.NoError(t, err)
		assert.NotEmpty(t, data)
	})

	t.Run("write to invalid path", func(t *testing.T) {
		installConfig := &installer.Config{}
		err := c.writeInstallerConfig(installConfig, "/nonexistent/dir/config.yaml")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to write config file")
	})
}

func TestCustomizer_WriteInitrdConfig(t *testing.T) {
	tmpDir := t.TempDir()
	overlayDir := filepath.Join(tmpDir, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0755))

	config := &PlatformISOConfig{
		Directories: DirectoryConfig{
			Overlay: overlayDir,
			Work:    tmpDir,
		},
	}

	c := NewCustomizer(config, logging.DefaultLogger())

	t.Run("write to valid path", func(t *testing.T) {
		configPath := filepath.Join(tmpDir, "initrd-config.yaml")
		initrdConfig := &initrd.Config{
			RootDevice: "/dev/sda2",
		}

		err := c.writeInitrdConfig(initrdConfig, configPath)
		require.NoError(t, err)

		data, err := os.ReadFile(configPath)
		require.NoError(t, err)
		assert.NotEmpty(t, data)
	})

	t.Run("write to invalid path", func(t *testing.T) {
		initrdConfig := &initrd.Config{}
		err := c.writeInitrdConfig(initrdConfig, "/nonexistent/dir/config.yaml")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to write config file")
	})
}
