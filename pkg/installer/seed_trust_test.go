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

package installer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/quirks"
	"github.com/jeremyhahn/go-trusted-platform/pkg/seedtrust"
)

// writeSeedTrustKey writes a PEM file with n new public keys and returns its
// path and the DER of each key.
func writeSeedTrustKey(t *testing.T, n int) (path string, spkis [][]byte) {
	t.Helper()
	var file []byte
	for range n {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		require.NoError(t, err)
		spkis = append(spkis, der)
		file = append(file, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)
	}
	path = filepath.Join(t.TempDir(), "seed-trust.pem")
	require.NoError(t, os.WriteFile(path, file, 0o600))
	return path, spkis
}

// seedTrustCmdline is the command line buildUKI signs for a disk node with
// config, on a machine started with live.
func seedTrustCmdline(t *testing.T, config *Config, live string) (string, error) {
	t.Helper()
	inst := &installer{config: config, logger: createTestLogger(), cmdlineFile: writeLiveCmdline(t, live)}
	liveCmdline := inst.liveCmdline()
	require.Equal(t, live+"\n", liveCmdline)
	return inst.ukiCmdline(&DiskInfo{Device: "/dev/sda", MappedDevice: "/dev/mapper/cryptroot"}, nil, liveCmdline)
}

func TestBuildUKICmdlineCarriesSeedTrust(t *testing.T) {
	without, err := seedTrustCmdline(t, createTestConfig(), "quiet")
	require.NoError(t, err)

	for name, keys := range map[string]int{"one key": 1, "the two keys of a hybrid": 2} {
		t.Run(name, func(t *testing.T) {
			path, spkis := writeSeedTrustKey(t, keys)
			config := createTestConfig()
			config.SeedTrustKey = path

			cmdline, err := seedTrustCmdline(t, config, "quiet")
			require.NoError(t, err)

			pin, err := seedtrust.FromCmdline(cmdline)
			require.NoError(t, err)
			require.Len(t, pin, keys)
			require.NoError(t, pin.Check(spkis...))
			assert.Equal(t, without+" "+pin.Arg(), cmdline, "the parameter is all the key adds")
		})
	}
}

// TestBuildUKICmdlineWithoutSeedTrustKey is an install outside the strict
// posture: with no key named the command line has no parameter.
func TestBuildUKICmdlineWithoutSeedTrustKey(t *testing.T) {
	config := createTestConfig()
	require.NoError(t, config.Validate())

	cmdline, err := seedTrustCmdline(t, config, "quiet")
	require.NoError(t, err)
	console := strings.Join(quirks.ResolveIdentity(config.HardwareIdentity()).KernelCmdline, " ")
	assert.Equal(t, "root=/dev/mapper/cryptroot rd.luks.name=cryptroot rootfstype=ext4 ro "+console, cmdline)
}

func TestBuildUKIIgnoresLiveSeedTrust(t *testing.T) {
	path, spkis := writeSeedTrustKey(t, 1)
	live := "platform_debug_sink=http://192.0.2.1/d " + seedtrust.Param + "=sha256:" + strings.Repeat("ab", 32)

	config := createTestConfig()
	config.Debug = true
	cmdline, err := seedTrustCmdline(t, config, live)
	require.NoError(t, err)
	assert.Contains(t, cmdline, "platform_debug_sink=http://192.0.2.1/d", "the live command line was read")
	assert.NotContains(t, cmdline, seedtrust.Param)

	config.SeedTrustKey = path
	cmdline, err = seedTrustCmdline(t, config, live)
	require.NoError(t, err)
	pin, err := seedtrust.FromCmdline(cmdline)
	require.NoError(t, err)
	assert.NoError(t, pin.Check(spkis...))
}

// TestInstall_RefusesUnusableSeedTrustKeyBeforeAnythingDestructive: a key file
// that cannot be read or parsed ends the install before it clears the TPM or
// touches the disk, and buildUKI refuses it as well.
func TestInstall_RefusesUnusableSeedTrustKeyBeforeAnythingDestructive(t *testing.T) {
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage.pem")
	require.NoError(t, os.WriteFile(garbage, []byte("no key\n"), 0o600))

	for name, path := range map[string]string{
		"a missing file":     filepath.Join(dir, "missing.pem"),
		"a file with no key": garbage,
	} {
		t.Run(name, func(t *testing.T) {
			r := newInstallRecorder(t, "alpine_start=autoinstall")
			r.installer.config.SeedTrustKey = path
			// Stops a regression at the first disk step so it reports below.
			r.disk.On("CreatePartitionTable", mock.Anything, mock.Anything).Return(errors.New("disk touched")).Maybe()

			err := r.installer.Install(context.Background())
			var keyErr *seedtrust.KeyFileError
			require.ErrorAs(t, err, &keyErr)
			assert.ErrorContains(t, err, path)
			assert.Empty(t, *r.modprobes, "the TPM was not cleared")
			r.disk.AssertNotCalled(t, "CreatePartitionTable", mock.Anything, mock.Anything)

			_, err = seedTrustCmdline(t, r.installer.config, "quiet")
			require.ErrorAs(t, err, &keyErr)
			assert.ErrorContains(t, err, path)
		})
	}
}

func TestConfigValidateRefusesSeedTrustInUKICmdline(t *testing.T) {
	path, _ := writeSeedTrustKey(t, 1)
	digest := "sha256:" + strings.Repeat("ab", 32)
	for name, cmdline := range map[string]string{
		"a digest":          "quiet " + seedtrust.Param + "=" + digest,
		"no digest":         seedtrust.Param + "= quiet",
		"no value":          seedtrust.Param,
		"the digest, twice": seedtrust.Param + "=" + digest + " " + seedtrust.Param + "=" + digest,
	} {
		t.Run(name, func(t *testing.T) {
			config := createTestConfig()
			config.UKI = &UKIConfig{Cmdline: cmdline}
			assert.ErrorIs(t, config.Validate(), ErrSeedTrustInUKICmdline)
			config.SeedTrustKey = path
			assert.ErrorIs(t, config.Validate(), ErrSeedTrustInUKICmdline)
		})
	}

	config := createTestConfig()
	config.UKI = &UKIConfig{Cmdline: "quiet " + seedtrust.Param + "_other=1"}
	assert.NoError(t, config.Validate())
}

func TestConfigValidateStrictNeedsSeedTrustKey(t *testing.T) {
	config := createTestConfig()
	require.NoError(t, config.Validate(), "outside the strict posture no key is needed")

	config.OS.FIPS = true
	require.ErrorIs(t, config.Validate(), ErrSeedTrustKeyRequired)
	_, err := NewInstaller(createTestLogger(), config)
	require.ErrorIs(t, err, ErrSeedTrustKeyRequired)

	config.SeedTrustKey, _ = writeSeedTrustKey(t, 1)
	assert.NoError(t, config.Validate())
}

// TestInstallConfigCarriesSeedTrustKey: the install configuration file keeps
// the key, and a FIPS one written without it is not loaded.
func TestInstallConfigCarriesSeedTrustKey(t *testing.T) {
	config := createTestConfig()
	config.OS.FIPS = true
	file := filepath.Join(t.TempDir(), "install.yaml")

	require.NoError(t, WriteInstallConfig(config, file))
	_, err := LoadInstallConfig(file)
	require.ErrorIs(t, err, ErrSeedTrustKeyRequired)

	config.SeedTrustKey = "/media/cdrom/seed-trust.pem"
	require.NoError(t, WriteInstallConfig(config, file))
	loaded, err := LoadInstallConfig(file)
	require.NoError(t, err)
	assert.Equal(t, config.SeedTrustKey, loaded.SeedTrustKey)
}

// TestUKIRebuildKeepsSeedTrust: the UKI rebuilt after a kernel update has the
// parameter of the command line the installer wrote, once and unchanged.
func TestUKIRebuildKeepsSeedTrust(t *testing.T) {
	config := createTestConfig()
	path, spkis := writeSeedTrustKey(t, 2)
	config.SeedTrustKey = path
	cmdline, err := seedTrustCmdline(t, config, "quiet")
	require.NoError(t, err)

	f := newRebuildFixture(t)
	persisted := filepath.Join(filepath.Dir(f.bootDir), "cmdline")
	require.FileExists(t, persisted)
	require.NoError(t, os.WriteFile(persisted, []byte(cmdline+"\n"), 0o600))

	require.NoError(t, f.rebuilder.Rebuild(context.Background(), f.kver))
	assert.Equal(t, cmdline, f.builder.gotCmdline)
	pin, err := seedtrust.FromCmdline(f.builder.gotCmdline)
	require.NoError(t, err)
	assert.NoError(t, pin.Check(spkis...))
}
