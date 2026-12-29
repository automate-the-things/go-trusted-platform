// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package installer

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func installInitScripts(t *testing.T, root string, names ...string) {
	t.Helper()
	dir := filepath.Join(root, "etc", "init.d")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	for _, name := range names {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("#!/sbin/openrc-run\n"), 0o755))
	}
}

// TestInstalledServices_EnablesTheIPsecServices: a node with the IPsec
// -openrc packages gets charon and its module host in the default runlevel,
// so the VICI socket exists after a reboot.
func TestInstalledServices_EnablesTheIPsecServices(t *testing.T) {
	root := t.TempDir()
	installInitScripts(t, root, "charon", "xkms-p11-kit", "ovsdb-server", "networking", "unrelated")

	assert.Equal(t, []openRCService{
		{name: "ovsdb-server", runlevel: "boot"},
		{name: "networking", runlevel: "default"},
		{name: "xkms-p11-kit", runlevel: "default"},
		{name: "charon", runlevel: "default"},
	}, installedServices(root, nil))
}

// TestInstalledServices_EnablesConfiguredServices: a target that names extra
// services (the Pi's pcscd) gets them in the default runlevel after the
// installer's own set; a node without them configured never enables them,
// even when the init script is present.
func TestInstalledServices_EnablesConfiguredServices(t *testing.T) {
	root := t.TempDir()
	installInitScripts(t, root, "networking", "pcscd")

	assert.Equal(t, []openRCService{
		{name: "networking", runlevel: "default"},
		{name: "pcscd", runlevel: "default"},
	}, installedServices(root, []string{"pcscd"}))

	assert.Equal(t, []openRCService{
		{name: "networking", runlevel: "default"},
	}, installedServices(root, nil), "pcscd is enabled only where configured")

	assert.Equal(t, []openRCService{
		{name: "networking", runlevel: "default"},
	}, installedServices(root, []string{"missing"}), "a configured service without an init script is skipped")
}

// TestInstalledServices_SkipsServicesNotInstalled: a node without the
// packages, or without any init scripts, enables nothing it lacks.
func TestInstalledServices_SkipsServicesNotInstalled(t *testing.T) {
	t.Run("no IPsec packages", func(t *testing.T) {
		root := t.TempDir()
		installInitScripts(t, root, "networking", "sshd")
		assert.Equal(t, []openRCService{
			{name: "networking", runlevel: "default"},
			{name: "sshd", runlevel: "default"},
		}, installedServices(root, nil))
	})
	t.Run("no init.d", func(t *testing.T) {
		assert.Empty(t, installedServices(t.TempDir(), []string{"pcscd"}))
	})
}

// A module counts as configured only when a line names exactly that module.
func TestConfigureKernelModules_MatchesWholeModuleNames(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "etc", "modules")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	existing := "af_packet\nigbvf\n# ixgbe is loaded by hand\ne1000e\n"
	require.NoError(t, os.WriteFile(path, []byte(existing), 0o644))
	ai := &alpineInstaller{config: &OSConfig{OS: OSAlpine}, logger: logging.DefaultLogger()}

	require.NoError(t, ai.configureKernelModules(root))

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, existing+"igb\nixgbe\ni40e\nmlx5_core\nbnxt_en\nfuse\n", string(got))
}

// Every installed node names fuse once in /etc/modules, whatever the file or
// the configuration already holds.
func TestConfigureKernelModules_LoadsFUSE(t *testing.T) {
	for _, tc := range []struct {
		name, existing string
		configured     []string
	}{
		{name: "empty file"},
		{name: "file names it", existing: "af_packet\nfuse\n"},
		{name: "configuration names it", existing: "af_packet\n", configured: []string{"fuse"}},
		{name: "both name it", existing: "fuse\n", configured: []string{"fuse", "fuse"}},
		{name: "only a comment and a longer name", existing: "# fuse\nfuseblk\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "etc", "modules")
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
			require.NoError(t, os.WriteFile(path, []byte(tc.existing), 0o644))
			ai := &alpineInstaller{config: &OSConfig{OS: OSAlpine, KernelModules: tc.configured}, logger: logging.DefaultLogger()}

			require.NoError(t, ai.configureKernelModules(root))

			got, err := os.ReadFile(path)
			require.NoError(t, err)
			named := 0
			for _, line := range strings.Split(string(got), "\n") {
				if line == "fuse" {
					named++
				}
			}
			assert.Equal(t, 1, named, "/etc/modules:\n%s", got)
		})
	}
}

// On a platform kernel fuse is built in, and modprobe accepts the name only
// because the release's modules.builtin lists it: the install of that kernel
// keeps the file, so the line in /etc/modules is no error at boot.
func TestConfigureKernelModules_BuiltInFUSEIsKnownToModprobe(t *testing.T) {
	const release = "6.12.110-0-virt"
	artifacts := writeKernelArtifacts(t, "virt", release)

	// The tree modules_install writes for a kernel with CONFIG_FUSE_FS=y.
	tree := t.TempDir()
	builtin := filepath.Join("lib", "modules", release, "modules.builtin")
	require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(tree, builtin)), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(tree, builtin), []byte("kernel/fs/fuse/fuse.ko\n"), 0o644))
	tarball := filepath.Join(artifacts, "modules-virt.tar.gz")
	before, err := os.ReadFile(tarball)
	require.NoError(t, err)
	out, err := mediaKernelRunner(t.Context(), "tar", "-czf", tarball, "-C", tree, filepath.Dir(builtin))
	require.NoError(t, err, string(out))
	after, err := os.ReadFile(tarball)
	require.NoError(t, err)
	sumsPath := filepath.Join(artifacts, "SHA256SUMS")
	sums, err := os.ReadFile(sumsPath)
	require.NoError(t, err)
	oldSum, newSum := sha256.Sum256(before), sha256.Sum256(after)
	require.NoError(t, os.WriteFile(sumsPath, []byte(strings.ReplaceAll(string(sums),
		hex.EncodeToString(oldSum[:]), hex.EncodeToString(newSum[:]))), 0o644))

	var calls []string
	orig := mediaKernelRunner
	mediaKernelRunner = kernelRunnerRecorder(t, &calls, nil)
	defer func() { mediaKernelRunner = orig }()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "etc"), 0o755))
	ai := newMediaKernelInstaller(t, artifacts)

	require.NoError(t, ai.installMediaKernel(t.Context(), root))
	require.NoError(t, ai.configureKernelModules(root))

	modules, err := os.ReadFile(filepath.Join(root, "etc", "modules"))
	require.NoError(t, err)
	assert.Contains(t, strings.Fields(string(modules)), "fuse")
	installed, err := os.ReadFile(filepath.Join(root, builtin))
	require.NoError(t, err)
	assert.Contains(t, string(installed), "/fuse.ko\n")
}

// OpenRC reads /etc/modules only when its modules service is in a runlevel.
func TestInstalledServices_LoadsKernelModulesAtBoot(t *testing.T) {
	root := t.TempDir()
	installInitScripts(t, root, "modules", "networking")

	assert.Equal(t, []openRCService{
		{name: "modules", runlevel: "boot"},
		{name: "networking", runlevel: "default"},
	}, installedServices(root, nil))
}
