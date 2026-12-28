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

package netboot

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode/authenticodetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/container"
	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/diskimagetest"
)

// x86BuildConfig is a build of the x86_64 set alone, without Secure Boot.
func x86BuildConfig(t *testing.T) *Config {
	t.Helper()
	cfg := buildConfig(t, diskimagetest.PlatformConfig(t))
	cfg.Sets = []Set{X86_64Set}
	cfg.X86BinariesDir = diskimagetest.Binaries(t, elf.EM_X86_64)
	pinFakeRelease(t, cfg.CacheDir, "x86_64", X86_64Set.Flavour)
	return cfg
}

// TestBuild_X86_64IPXEIsSigned: x86-64 firmware with Secure Boot on starts
// only what the db certificate verifies, so the build signs the iPXE with the
// key of the images that run, and names it in the index.
func TestBuild_X86_64IPXEIsSigned(t *testing.T) {
	pe := authenticodetest.MinimalPE(authenticodetest.MachineAMD64)

	t.Run("signed by the DB key", func(t *testing.T) {
		cfg := x86BuildConfig(t)
		db, install := kmsSecureBootConfig(t, cfg)
		cfg.X86IPXEFile = writeIPXE(t, pe)
		res, err := Build(context.Background(), cfg)
		require.NoError(t, err)

		media, err := container.LoadNetbootMedia(res.Dir)
		require.NoError(t, err)
		require.Equal(t, X86_64IPXEFile, media.X86_64IPXE)
		signed := filepath.Join(res.Dir, filepath.FromSlash(media.X86_64IPXE))
		verifier := authenticode.NewVerifier(context.Background(), nil)
		require.NoError(t, verifier.VerifyFile(signed))
		signer, err := verifier.ExtractCertificateFile(signed)
		require.NoError(t, err)
		assert.True(t, signer.Equal(db), "the iPXE is signed by the DB key")
		// The same set's kernel installs the machine, so the other key signs it.
		assertSignedBy(t, filepath.Join(res.Dir, container.NetbootMediaSetsDir, container.MediaSetX86_64, "vmlinuz-lts"), install, db)
		verifySums(t, res.Dir)
		sums, err := os.ReadFile(filepath.Join(res.Dir, container.NetbootMediaSums))
		require.NoError(t, err)
		assert.Contains(t, string(sums), "  "+X86_64IPXEFile+"\n")
	})
	t.Run("without Secure Boot it is placed as built", func(t *testing.T) {
		cfg := x86BuildConfig(t)
		cfg.X86IPXEFile = writeIPXE(t, pe)
		res, err := Build(context.Background(), cfg)
		require.NoError(t, err)
		got, err := os.ReadFile(filepath.Join(res.Dir, filepath.FromSlash(X86_64IPXEFile)))
		require.NoError(t, err)
		assert.Equal(t, pe, got)
	})
	t.Run("a build without the file has no field", func(t *testing.T) {
		res, err := Build(context.Background(), x86BuildConfig(t))
		require.NoError(t, err)
		index, err := os.ReadFile(filepath.Join(res.Dir, container.NetbootMediaIndex))
		require.NoError(t, err)
		assert.NotContains(t, string(index), "x86_64_ipxe")
		assert.NoFileExists(t, filepath.Join(res.Dir, filepath.FromSlash(X86_64IPXEFile)))
	})
	t.Run("a build without an x86_64 set takes none", func(t *testing.T) {
		cfg := buildConfig(t, diskimagetest.PlatformConfig(t))
		cfg.X86IPXEFile = writeIPXE(t, pe)
		res, err := Build(context.Background(), cfg)
		require.NoError(t, err)
		assert.NoFileExists(t, filepath.Join(res.Dir, filepath.FromSlash(X86_64IPXEFile)))
	})

	driver := authenticodetest.MinimalPE(authenticodetest.MachineAMD64)
	binary.LittleEndian.PutUint16(driver[0xDC:0xDE], 11) // Subsystem: EFI_BOOT_SERVICE_DRIVER
	for name, data := range map[string][]byte{
		"not a PE image":           []byte("not a PE image"),
		"an arm64 EFI program":     authenticodetest.MinimalPE(authenticodetest.MachineARM64),
		"an x86-64 PE, no program": driver,
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			cfg := &Config{OutputDir: t.TempDir(), X86IPXEFile: writeIPXE(t, data)}
			err := cfg.placeX86IPXE(X86_64Set.Name, nil)
			var notEFI *NotX86_64EFIError
			require.ErrorAs(t, err, &notEFI)
			assert.Equal(t, cfg.X86IPXEFile, notEFI.File)
			assert.Contains(t, err.Error(), "is not an x86-64 EFI application")
			assert.NoFileExists(t, filepath.Join(cfg.OutputDir, filepath.FromSlash(X86_64IPXEFile)))
		})
	}
	t.Run("a named file that is absent fails the build", func(t *testing.T) {
		cfg := x86BuildConfig(t)
		cfg.X86IPXEFile = filepath.Join(t.TempDir(), "ipxe.efi")
		_, err := Build(context.Background(), cfg)
		var buildErr *BuildError
		require.ErrorAs(t, err, &buildErr)
		assert.Equal(t, X86_64Set.Name, buildErr.Set)
		assert.Equal(t, "verifying the x86-64 iPXE", buildErr.Step)
	})
	t.Run("a file that does not match its SHA256SUMS is refused", func(t *testing.T) {
		cfg := &Config{OutputDir: t.TempDir(), X86IPXEFile: writeIPXE(t, pe)}
		require.NoError(t, os.WriteFile(cfg.X86IPXEFile, authenticodetest.MinimalPE(authenticodetest.MachineARM64), 0o644))
		var buildErr *BuildError
		require.ErrorAs(t, cfg.placeX86IPXE(X86_64Set.Name, nil), &buildErr)
		assert.Equal(t, "verifying the x86-64 iPXE", buildErr.Step)
	})
}
