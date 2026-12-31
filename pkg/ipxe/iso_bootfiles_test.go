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

package ipxe

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check how the kernel, the initrd and the kernel
// arguments are found in an extracted ISO.

// TestParseBootConfig_GrubConfig tests parsing GRUB2 config format.
func TestParseBootConfig_GrubConfig(t *testing.T) {
	content := `
	menuentry 'Ubuntu Server' {
		linux /boot/vmlinuz root=UUID=abc quiet splash
		initrd /boot/initrd.img
	}`

	result := parseBootConfig(content)
	assert.Contains(t, result, "root=UUID=abc")
	assert.Contains(t, result, "quiet")
	assert.Contains(t, result, "splash")
}

// TestParseBootConfig_SyslinuxConfig tests parsing Syslinux config format.
func TestParseBootConfig_SyslinuxConfig(t *testing.T) {
	content := `
LABEL linux
  KERNEL vmlinuz
  APPEND initrd=initrd.img root=/dev/sda1 console=tty0
`

	result := parseBootConfig(content)
	assert.Contains(t, result, "root=/dev/sda1")
	assert.Contains(t, result, "console=tty0")
}

// TestFindBootFiles_NestedDirectory tests finding boot files in nested directories.
func TestFindBootFiles_NestedDirectory(t *testing.T) {
	tmpDir := t.TempDir()

	// Create nested boot directory
	bootDir := filepath.Join(tmpDir, "boot", "current")
	require.NoError(t, os.MkdirAll(bootDir, 0755))

	// Create kernel and initrd in nested directory
	require.NoError(t, os.WriteFile(filepath.Join(bootDir, "vmlinuz"), []byte("kernel"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(bootDir, "initrd.img"), []byte("initrd"), 0644))

	kernelPath, initrdPath, err := findBootFiles(tmpDir)
	require.NoError(t, err)

	assert.Contains(t, kernelPath, "vmlinuz")
	assert.Contains(t, initrdPath, "initrd.img")
}

// TestFindBootFiles_NoInitrd tests finding boot files when only kernel exists.
// The function requires both kernel and initrd to be present.
func TestFindBootFiles_NoInitrd(t *testing.T) {
	tmpDir := t.TempDir()

	// Create only kernel (no initrd)
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "vmlinuz"), []byte("kernel"), 0644))

	_, _, err := findBootFiles(tmpDir)

	// Should return an error because initrd is required
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "initrd file not found")
}

// TestFindBootFiles_NoKernel tests finding boot files when only initrd exists.
// The function requires both kernel and initrd to be present.
func TestFindBootFiles_NoKernel(t *testing.T) {
	tmpDir := t.TempDir()

	// Create only initrd (no kernel)
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "initrd.img"), []byte("initrd"), 0644))

	_, _, err := findBootFiles(tmpDir)

	// Should return an error because kernel is required
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "kernel file not found")
}

// TestParseBootConfig_KernelWithSingleArg tests parsing boot config with
// kernel command having only one argument.
func TestParseBootConfig_KernelWithSingleArg(t *testing.T) {
	content := `menuentry "Minimal" {
		linux /boot/vmlinuz quiet
	}`

	result := parseBootConfig(content)
	assert.Equal(t, "quiet", result)
}

// TestParseBootConfig_APPENDOnly tests parsing boot config with just APPEND
// keyword and no args.
func TestParseBootConfig_APPENDOnly(t *testing.T) {
	content := `LABEL test
		KERNEL vmlinuz
		APPEND`

	result := parseBootConfig(content)
	assert.Equal(t, "", result)
}

// TestFindBootFiles_RootKernel tests that standard locations are
// checked before recursive search.
func TestFindBootFiles_RootKernel(t *testing.T) {
	tmpDir := t.TempDir()

	// Create kernel in root
	err := os.WriteFile(filepath.Join(tmpDir, "vmlinuz"), []byte("kernel"), 0644)
	require.NoError(t, err)

	// Create initrd in root
	err = os.WriteFile(filepath.Join(tmpDir, "initrd"), []byte("initrd"), 0644)
	require.NoError(t, err)

	kernelPath, initrdPath, err := findBootFiles(tmpDir)
	require.NoError(t, err)

	assert.Contains(t, kernelPath, "vmlinuz")
	assert.Contains(t, initrdPath, "initrd")
}

// TestFindBootFiles_InitrdGz tests finding initrd.gz format.
func TestFindBootFiles_InitrdGz(t *testing.T) {
	tmpDir := t.TempDir()

	// Create vmlinuz and initrd.gz
	err := os.WriteFile(filepath.Join(tmpDir, "vmlinuz"), []byte("kernel"), 0644)
	require.NoError(t, err)

	err = os.WriteFile(filepath.Join(tmpDir, "initrd.gz"), []byte("initrd"), 0644)
	require.NoError(t, err)

	kernelPath, initrdPath, err := findBootFiles(tmpDir)
	require.NoError(t, err)

	assert.Contains(t, kernelPath, "vmlinuz")
	assert.Contains(t, initrdPath, "initrd.gz")
}

// TestFindBootFiles_BzImage tests finding bzImage kernel format.
func TestFindBootFiles_BzImage(t *testing.T) {
	tmpDir := t.TempDir()

	// Create bzImage and initramfs.img
	err := os.WriteFile(filepath.Join(tmpDir, "bzImage"), []byte("kernel"), 0644)
	require.NoError(t, err)

	err = os.WriteFile(filepath.Join(tmpDir, "initramfs.img"), []byte("initrd"), 0644)
	require.NoError(t, err)

	kernelPath, initrdPath, err := findBootFiles(tmpDir)
	require.NoError(t, err)

	assert.Contains(t, kernelPath, "bzImage")
	assert.Contains(t, initrdPath, "initramfs.img")
}

// TestParseBootConfig_EmptyContent tests parsing empty boot config content.
func TestParseBootConfig_EmptyContent(t *testing.T) {
	result := parseBootConfig("")
	assert.Equal(t, "", result)
}

// TestParseBootConfig_NoKernelArgs tests parsing boot config with kernel but no args.
func TestParseBootConfig_NoKernelArgs(t *testing.T) {
	content := `menuentry "Test" {
		linux /boot/vmlinuz
	}`

	result := parseBootConfig(content)
	assert.Equal(t, "", result)
}
