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
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode/authenticodetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// The Secure Boot key staging contract: CopySecureBootKeys stages the DB
// keypair at <iso-root>/secure-boot-keys, which the Alpine live environment
// mounts at /media/cdrom/secure-boot-keys. Every generated installer config
// MUST reference exactly that location — a URI pointing anywhere else (the
// historical /tmp/secureboot-keys bug) silently degrades every ISO install to
// on-node key generation, orphaning the certificates staged on the media.

// TestCopySecureBootKeys_InstallersPrivateKeyStaysOffTheMedia: the medium
// carries the certificate of the installer, whatever names its key, and never
// the key.
func TestCopySecureBootKeys_InstallersPrivateKeyStaysOffTheMedia(t *testing.T) {
	for name, tc := range map[string]struct {
		// rename moves the installer's pair in the keys directory.
		keyFile, certFile string
		section           string
	}{
		"by the names in the keys directory": {installer.SecureBootInstallKeyFile, installer.SecureBootInstallCertFile, ""},
		"by the platform config": {"medium.key", "medium.crt",
			"  install-db: {key-uri: \"file://" + SecureBootKeysMediaDir + "/medium.key\", cert-uri: \"file://" + SecureBootKeysMediaDir + "/medium.crt\"}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			keys, isoDir := t.TempDir(), t.TempDir()
			writeRunKeys(t, keys)
			install := writeInstallerPair(t, keys)
			require.NoError(t, os.Rename(filepath.Join(keys, installer.SecureBootInstallKeyFile), filepath.Join(keys, tc.keyFile)))
			require.NoError(t, os.Rename(filepath.Join(keys, installer.SecureBootInstallCertFile), filepath.Join(keys, tc.certFile)))
			key, err := os.ReadFile(filepath.Join(keys, tc.keyFile))
			require.NoError(t, err)
			c := NewCustomizer(&PlatformISOConfig{
				Security:    SecurityConfig{SecureBoot: true},
				Directories: DirectoryConfig{ISO: isoDir, Keys: keys},
			}, logging.DefaultLogger())

			baked, err := c.applySecurityOverrides([]byte("secure-boot:\n  enabled: true\n" + tc.section))
			require.NoError(t, err)
			require.NoError(t, c.CopySecureBootKeys(context.Background()))

			staged := filepath.Join(isoDir, SecureBootKeysISODirName)
			assert.True(t, readCert(t, filepath.Join(staged, installer.SecureBootInstallCertFile)).Equal(install))
			require.NoError(t, filepath.WalkDir(isoDir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				data, err := os.ReadFile(path)
				assert.NotContains(t, string(data), string(key), path)
				return err
			}))

			var config struct {
				SecureBoot installer.SecureBootConfig `yaml:"secure-boot"`
			}
			require.NoError(t, yaml.Unmarshal(baked, &config))
			require.NoError(t, config.SecureBoot.Validate())
			assert.Empty(t, config.SecureBoot.InstallDB.KeyURI, "the baked config names no private key of the installer")
			if tc.section != "" {
				assert.Equal(t, "file://"+SecureBootKeysMediaDir+"/"+installer.SecureBootInstallCertFile, config.SecureBoot.InstallDB.CertURI)
			}
		})
	}
}

// TestCopySecureBootKeys_BakedInstallerCertificateIsStaged: the certificate
// the baked config names is a file of the medium, for an installer pair that
// lies outside the keys directory, whatever that directory holds.
func TestCopySecureBootKeys_BakedInstallerCertificateIsStaged(t *testing.T) {
	for name, tc := range map[string]struct {
		keysDir func(t *testing.T) string
		section string
	}{
		"no keys directory": {func(t *testing.T) string { return filepath.Join(t.TempDir(), "none") },
			"  db: {key-uri: \"kms://platform/db\"}\n"},
		"an empty keys directory": {func(t *testing.T) string { return t.TempDir() },
			"  db: {key-uri: \"kms://platform/db\"}\n"},
		"public certificates only": {func(t *testing.T) string {
			dir := t.TempDir()
			writeRunKeys(t, dir)
			for _, key := range []string{"PK.key", "KEK.key", "DB.key"} {
				require.NoError(t, os.RemoveAll(filepath.Join(dir, key)))
			}
			return dir
		}, "  db: {key-uri: \"kms://platform/db\"}\n"},
		"the DB pair": {func(t *testing.T) string {
			dir := t.TempDir()
			writeRunKeys(t, dir)
			return dir
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			pairDir, isoDir := t.TempDir(), t.TempDir()
			install := writeInstallerPair(t, pairDir)
			keyFile := filepath.Join(pairDir, installer.SecureBootInstallKeyFile)
			c := NewCustomizer(&PlatformISOConfig{
				Security:    SecurityConfig{SecureBoot: true},
				Directories: DirectoryConfig{ISO: isoDir, Keys: tc.keysDir(t)},
			}, logging.DefaultLogger())

			baked, err := c.applySecurityOverrides([]byte("secure-boot:\n  enabled: true\n" + tc.section +
				"  install-db: {key-uri: \"file://" + keyFile + "\"}\n"))
			require.NoError(t, err)
			require.NoError(t, c.CopySecureBootKeys(context.Background()))

			var config struct {
				SecureBoot installer.SecureBootConfig `yaml:"secure-boot"`
			}
			require.NoError(t, yaml.Unmarshal(baked, &config))
			file, ok := secureBootMediaFileName(config.SecureBoot.InstallDB.CertURI)
			require.True(t, ok, config.SecureBoot.InstallDB.CertURI)
			staged := filepath.Join(isoDir, SecureBootKeysISODirName)
			assert.True(t, readCert(t, filepath.Join(staged, file)).Equal(install))
			assert.NoFileExists(t, filepath.Join(staged, installer.SecureBootInstallKeyFile))
		})
	}

	t.Run("a section that names nothing", func(t *testing.T) {
		c := NewCustomizer(&PlatformISOConfig{Security: SecurityConfig{SecureBoot: true}}, logging.DefaultLogger())
		baked, err := c.applySecurityOverrides([]byte("secure-boot:\n  enabled: true\n  install-db: {}\n"))
		require.NoError(t, err)
		assert.NotContains(t, string(baked), "install-db")
	})
}

// TestBuilder_InstallersPrivateKeyStaysOffTheMedia: the builder's own copy of
// the keys directory leaves it out too, with the key store below it.
func TestBuilder_InstallersPrivateKeyStaysOffTheMedia(t *testing.T) {
	keys, isoDir := t.TempDir(), t.TempDir()
	build := &ISOBuildConfig{SecureBoot: true, GenerateKeys: true, KeysDir: keys, WorkDir: t.TempDir()}
	decision, err := EnsureSecureBootKeys(context.Background(), logging.DefaultLogger(), build)
	require.NoError(t, err)
	require.Equal(t, SecureBootKeysGenerated, decision)
	require.FileExists(t, filepath.Join(keys, installer.SecureBootInstallKeyFile))

	require.NoError(t, NewBuilder(logging.DefaultLogger()).copySecureBootKeys(&ISOConfig{ISODir: isoDir, KeysDir: keys}))

	staged := filepath.Join(isoDir, stagedKeysDirName(keys))
	assert.FileExists(t, filepath.Join(staged, "DB.key"))
	assert.FileExists(t, filepath.Join(staged, installer.SecureBootInstallCertFile))
	require.NoError(t, filepath.WalkDir(staged, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !isInstallerKeyName(d.Name()) {
			return err
		}
		private, err := isPrivateArtifact(path)
		assert.False(t, private, path)
		return err
	}))
}

// TestPackedTree_InstallersConfiguredKeyStaysOffTheMedia builds the tree that
// is packed, customizer and builder both, for an installer key only the
// platform config tells from the other files of the keys directory.
func TestPackedTree_InstallersConfiguredKeyStaysOffTheMedia(t *testing.T) {
	for name, secureBoot := range map[string]bool{"Secure Boot on": true, "Secure Boot off": false} {
		t.Run(name, func(t *testing.T) { packConfiguredInstallerKey(t, secureBoot) })
	}
}

func packConfiguredInstallerKey(t *testing.T, secureBoot bool) {
	t.Helper()
	keys, isoDir := t.TempDir(), t.TempDir()
	writeRunKeys(t, keys)
	install := writeInstallerPair(t, keys)
	require.NoError(t, os.Rename(filepath.Join(keys, installer.SecureBootInstallKeyFile), filepath.Join(keys, "medium.key")))
	require.NoError(t, os.Rename(filepath.Join(keys, installer.SecureBootInstallCertFile), filepath.Join(keys, "medium.crt")))
	key, err := os.ReadFile(filepath.Join(keys, "medium.key"))
	require.NoError(t, err)
	config := writeConfig(t, t.TempDir(), "secure-boot:\n  enabled: true\n  install-db:\n    key-uri: file:///media/cdrom/secure-boot-keys/medium.key\n    cert-uri: file:///media/cdrom/secure-boot-keys/medium.crt\n")

	c := NewCustomizer(&PlatformISOConfig{
		Security:    SecurityConfig{SecureBoot: secureBoot},
		Directories: DirectoryConfig{ISO: isoDir, Keys: keys},
	}, logging.DefaultLogger())
	data, err := os.ReadFile(config)
	require.NoError(t, err)
	_, err = c.applySecurityOverrides(data)
	require.NoError(t, err)
	require.NoError(t, c.CopySecureBootKeys(context.Background()))

	// A keys directory given by a link holds the same key.
	link := filepath.Join(t.TempDir(), SecureBootKeysISODirName)
	require.NoError(t, os.Symlink(keys, link))
	for _, dir := range []string{link, keys} {
		require.NoError(t, NewBuilder(logging.DefaultLogger()).copySecureBootKeys(
			&ISOConfig{ISODir: isoDir, KeysDir: dir, PlatformConfigFile: config}))
		staged := filepath.Join(isoDir, stagedKeysDirName(dir))
		assert.NoFileExists(t, filepath.Join(staged, "medium.key"))
		assert.True(t, readCert(t, filepath.Join(staged, "medium.crt")).Equal(install))
		for _, name := range []string{"DB.key", "DB.crt"} {
			want, err := os.ReadFile(filepath.Join(keys, name))
			require.NoError(t, err)
			got, err := os.ReadFile(filepath.Join(staged, name))
			require.NoError(t, err)
			assert.Equal(t, want, got, name)
		}
	}
	require.NoError(t, filepath.WalkDir(isoDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		packed, err := os.ReadFile(path)
		assert.NotContains(t, string(packed), string(key), path)
		return err
	}))
}

// TestEnsureSecureBootKeys_InstallerKey: generation adds the installer's pair
// to a set that has none, and replaces nothing.
func TestEnsureSecureBootKeys_InstallerKey(t *testing.T) {
	ensure := func(t *testing.T, keys, config string) {
		t.Helper()
		decision, err := EnsureSecureBootKeys(context.Background(), logging.DefaultLogger(),
			&ISOBuildConfig{SecureBoot: true, GenerateKeys: true, KeysDir: keys, WorkDir: t.TempDir(), PlatformConfigFile: config})
		require.NoError(t, err)
		require.Equal(t, SecureBootKeysExisting, decision)
	}
	existing := func(t *testing.T) string {
		keys := t.TempDir()
		writeRunKeys(t, keys)
		return keys
	}

	t.Run("added once to an existing set", func(t *testing.T) {
		keys := existing(t)
		run := readCert(t, filepath.Join(keys, "DB.crt"))
		ensure(t, keys, "")
		install := readCert(t, filepath.Join(keys, installer.SecureBootInstallCertFile))
		assert.True(t, readCert(t, filepath.Join(keys, "DB.crt")).Equal(run))
		assert.NotEqual(t, run.RawSubjectPublicKeyInfo, install.RawSubjectPublicKeyInfo)
		ensure(t, keys, "")
		assert.True(t, readCert(t, filepath.Join(keys, installer.SecureBootInstallCertFile)).Equal(install))
	})

	t.Run("a certificate whose key is elsewhere is kept", func(t *testing.T) {
		keys := existing(t)
		install := writeInstallerPair(t, keys)
		require.NoError(t, os.Remove(filepath.Join(keys, installer.SecureBootInstallKeyFile)))
		ensure(t, keys, "")
		assert.True(t, readCert(t, filepath.Join(keys, installer.SecureBootInstallCertFile)).Equal(install))
		assert.NoFileExists(t, filepath.Join(keys, installer.SecureBootInstallKeyFile))
	})

	t.Run("a key the platform config names", func(t *testing.T) {
		keys := existing(t)
		keyPath, _ := authenticodetest.WriteKeyPair(t, t.TempDir())
		ensure(t, keys, writeConfig(t, t.TempDir(), "secure-boot:\n  enabled: true\n  install-db: {key-uri: \"file://"+keyPath+"\"}\n"))
		assert.NoFileExists(t, filepath.Join(keys, installer.SecureBootInstallKeyFile))
	})
}

func TestSecureBootKeysMediaDirMatchesISOStaging(t *testing.T) {
	want := "/media/cdrom/" + SecureBootKeysISODirName
	if SecureBootKeysMediaDir != want {
		t.Fatalf("SecureBootKeysMediaDir = %q, want %q", SecureBootKeysMediaDir, want)
	}
	if SecureBootKeysISODirName != "secure-boot-keys" {
		t.Fatalf("SecureBootKeysISODirName = %q, want secure-boot-keys", SecureBootKeysISODirName)
	}
}

func TestBuildInstallerConfigSecureBootMediaURIs(t *testing.T) {
	config := &PlatformISOConfig{
		Alpine: AlpineConfig{
			Version: "3.22.2",
			Mirror:  "http://example.com",
		},
		RootFS: RootFSConfig{
			Type: "ext4",
		},
		Security: SecurityConfig{
			SecureBoot: true,
		},
	}

	customizer := NewCustomizer(config, nil)
	cfg, err := customizer.buildInstallerConfig()
	if err != nil {
		t.Fatalf("buildInstallerConfig: %v", err)
	}

	if cfg.SecureBoot == nil {
		t.Fatal("SecureBoot config not generated")
	}
	if !cfg.SecureBoot.Enabled {
		t.Error("SecureBoot.Enabled = false, want true")
	}
	if cfg.SecureBoot.ResignMode != installer.SecureBootResignModeLocal {
		t.Errorf("ResignMode = %q, want %q", cfg.SecureBoot.ResignMode, installer.SecureBootResignModeLocal)
	}

	wantKey := "file://" + SecureBootKeysMediaDir + "/DB.key"
	wantCert := "file://" + SecureBootKeysMediaDir + "/DB.crt"
	if cfg.SecureBoot.DB.KeyURI != wantKey {
		t.Errorf("DB.KeyURI = %q, want %q", cfg.SecureBoot.DB.KeyURI, wantKey)
	}
	if cfg.SecureBoot.DB.CertURI != wantCert {
		t.Errorf("DB.CertURI = %q, want %q", cfg.SecureBoot.DB.CertURI, wantCert)
	}

	// The generated config must satisfy the installer's own validation.
	if err := cfg.SecureBoot.Validate(); err != nil {
		t.Errorf("generated SecureBoot config fails installer validation: %v", err)
	}
}

func TestBuildInstallerConfigSecureBootDisabled(t *testing.T) {
	config := &PlatformISOConfig{
		Alpine: AlpineConfig{
			Version: "3.22.2",
			Mirror:  "http://example.com",
		},
		RootFS: RootFSConfig{
			Type: "ext4",
		},
	}

	customizer := NewCustomizer(config, nil)
	cfg, err := customizer.buildInstallerConfig()
	if err != nil {
		t.Fatalf("buildInstallerConfig: %v", err)
	}
	if cfg.SecureBoot != nil {
		t.Errorf("SecureBoot config generated despite disabled setting: %+v", cfg.SecureBoot)
	}
}

func TestGenerateInstallConfigSecureBootMediaURIs(t *testing.T) {
	buildConfig := &ISOBuildConfig{
		AlpineVersion: "3.22.2",
		SecureBoot:    true,
	}

	cfg := buildConfig.generateInstallConfig()
	if cfg.SecureBoot == nil {
		t.Fatal("SecureBoot config not generated")
	}

	wantKey := "file://" + SecureBootKeysMediaDir + "/DB.key"
	wantCert := "file://" + SecureBootKeysMediaDir + "/DB.crt"
	if cfg.SecureBoot.DB.KeyURI != wantKey {
		t.Errorf("DB.KeyURI = %q, want %q", cfg.SecureBoot.DB.KeyURI, wantKey)
	}
	if cfg.SecureBoot.DB.CertURI != wantCert {
		t.Errorf("DB.CertURI = %q, want %q", cfg.SecureBoot.DB.CertURI, wantCert)
	}
	if err := cfg.SecureBoot.Validate(); err != nil {
		t.Errorf("generated SecureBoot config fails installer validation: %v", err)
	}
}

func TestGenerateInstallConfigSecureBootDisabled(t *testing.T) {
	buildConfig := &ISOBuildConfig{AlpineVersion: "3.22.2"}
	cfg := buildConfig.generateInstallConfig()
	if cfg.SecureBoot != nil {
		t.Errorf("SecureBoot config generated despite disabled setting: %+v", cfg.SecureBoot)
	}
}
