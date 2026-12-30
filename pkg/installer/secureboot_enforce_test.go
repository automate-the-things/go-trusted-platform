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
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func writeTestCertPEM(t *testing.T, path, cn string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.NoError(t, os.WriteFile(path, pemBytes, 0644))
}

// TestEnforceSecureBoot_NoopWhenDisabled verifies the safe DEFAULT: enforcement
// is a no-op unless BOTH enabled and enforce are set. These cases must return
// nil without touching any signer, efivarfs, or the disk.
func TestEnforceSecureBoot_NoopWhenDisabled(t *testing.T) {
	cases := []struct {
		name string
		sb   *SecureBootConfig
	}{
		{"nil secure boot", nil},
		{"disabled even if enforce set", &SecureBootConfig{Enabled: false, Enforce: true}},
		{"enabled but enforce off (default)", &SecureBootConfig{Enabled: true, Enforce: false}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			i := &installer{
				logger: logging.DefaultLogger(),
				config: &Config{OS: &OSConfig{}, SecureBoot: c.sb},
			}
			require.NoError(t, i.enforceSecureBoot(context.Background(), nil))
		})
	}
}

// TestEnforceSecureBoot_SkipsWhenDBUnavailable verifies the step-2 guard: when
// the DB signing material cannot be resolved (here an invalid backend, which
// fails before any filesystem write), enforcement is skipped and the install is
// NOT aborted.
func TestEnforceSecureBoot_SkipsWhenDBUnavailable(t *testing.T) {
	keysDir := t.TempDir()
	i := &installer{
		logger: logging.DefaultLogger(),
		config: &Config{
			OS: &OSConfig{Hostname: "test"},
			SecureBoot: &SecureBootConfig{
				Enabled: true,
				Enforce: true,
				DB: SecureBootKeyRef{
					KeyConfig: common.KeyConfig{StoreType: "not-a-backend"},
					KeyURI:    "file://" + filepath.Join(keysDir, "DB.key"),
				},
				PK:  SecureBootKeyRef{KeyURI: "file://pk"},
				KEK: SecureBootKeyRef{KeyURI: "file://kek"},
			},
		},
	}

	// Invalid backend -> resolveSecureBootSigner errors before generating keys
	// -> warn-and-skip, never a failed install.
	require.NoError(t, i.enforceSecureBoot(context.Background(), nil))

	// No key material should have been produced under the temp keys directory.
	entries, err := os.ReadDir(keysDir)
	require.NoError(t, err)
	assert.Empty(t, entries, "no keys should be generated when the DB backend is invalid")
}

// TestResolveSecureBootEnrollCerts_FromFileURIs resolves PK and KEK certificates
// from file:// cert-uri references.
func TestResolveSecureBootEnrollCerts_FromFileURIs(t *testing.T) {
	dir := t.TempDir()
	pkPath := filepath.Join(dir, "mypk.crt")
	kekPath := filepath.Join(dir, "mykek.crt")
	writeTestCertPEM(t, pkPath, "PK")
	writeTestCertPEM(t, kekPath, "KEK")

	i := &installer{
		logger: logging.DefaultLogger(),
		config: &Config{SecureBoot: &SecureBootConfig{
			Enabled: true,
			Enforce: true,
			PK:      SecureBootKeyRef{CertURI: "file://" + pkPath},
			KEK:     SecureBootKeyRef{CertURI: "file://" + kekPath},
			DB:      SecureBootKeyRef{KeyURI: "file://" + filepath.Join(dir, "DB.key")},
		}},
	}

	pk, kek, err := i.resolveSecureBootEnrollCerts()
	require.NoError(t, err)
	require.NotNil(t, pk)
	require.NotNil(t, kek)
	assert.Equal(t, "PK", pk.Subject.CommonName)
	assert.Equal(t, "KEK", kek.Subject.CommonName)
}

// writeTestCertDER writes a self-signed certificate as raw DER.
func writeTestCertDER(t *testing.T, path, cn string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, der, 0644))
}

// TestResolveSecureBootEnrollCerts_DERFiles resolves PK/KEK certificates
// stored as raw DER. The ISO build's enforcement gate stages any artifact
// that positively parses as certificate material — PEM or DER — so the
// installer must accept both: a DER cert that passed the build but failed
// here would make enforceSecureBoot warn-and-skip, shipping a node with
// enforce requested and no enforcement (#50, round-10 review).
func TestResolveSecureBootEnrollCerts_DERFiles(t *testing.T) {
	dir := t.TempDir()
	pkPath := filepath.Join(dir, "PK.der")
	kekPath := filepath.Join(dir, "KEK.der")
	writeTestCertDER(t, pkPath, "PK-DER")
	writeTestCertDER(t, kekPath, "KEK-DER")

	i := &installer{
		logger: logging.DefaultLogger(),
		config: &Config{SecureBoot: &SecureBootConfig{
			Enabled: true,
			Enforce: true,
			PK:      SecureBootKeyRef{CertURI: "file://" + pkPath},
			KEK:     SecureBootKeyRef{CertURI: "file://" + kekPath},
			DB:      SecureBootKeyRef{KeyURI: "file://" + filepath.Join(dir, "DB.key")},
		}},
	}

	pk, kek, err := i.resolveSecureBootEnrollCerts()
	require.NoError(t, err)
	require.NotNil(t, pk)
	require.NotNil(t, kek)
	assert.Equal(t, "PK-DER", pk.Subject.CommonName)
	assert.Equal(t, "KEK-DER", kek.Subject.CommonName)
}

// TestResolveSecureBootEnrollCerts_MissingCertErrors verifies a typed Secure
// Boot error when neither a cert-uri nor an on-disk PK.crt can be resolved.
func TestResolveSecureBootEnrollCerts_MissingCertErrors(t *testing.T) {
	dir := t.TempDir()
	i := &installer{
		logger: logging.DefaultLogger(),
		config: &Config{SecureBoot: &SecureBootConfig{
			Enabled: true,
			Enforce: true,
			// No file:// cert-uris; the on-node dir fallback has no PK.crt.
			DB: SecureBootKeyRef{KeyURI: "file://" + filepath.Join(dir, "DB.key")},
		}},
	}

	_, _, err := i.resolveSecureBootEnrollCerts()
	require.Error(t, err)
	var ierr *InstallerError
	require.ErrorAs(t, err, &ierr)
	assert.Equal(t, ErrorTypeSecureBoot, ierr.Type)
}

// TestResolveInstallerEnrollCerts gives the certificate of the installer to a
// machine with a disk and to no diskless one. Media without that certificate
// still enroll; a configured certificate that is absent is an error.
func TestResolveInstallerEnrollCerts(t *testing.T) {
	path := filepath.Join(t.TempDir(), SecureBootInstallCertFile)
	writeTestCertPEM(t, path, "INSTALL-DB")
	newInst := func(bootModel, certURI string) *installer {
		return &installer{
			logger:    logging.DefaultLogger(),
			bootModel: bootModel,
			config: &Config{SecureBoot: &SecureBootConfig{
				Enabled:   true,
				Enforce:   true,
				InstallDB: SecureBootKeyRef{CertURI: certURI},
			}},
		}
	}

	certs, err := newInst("", "file://"+path).resolveInstallerEnrollCerts()
	require.NoError(t, err)
	require.Len(t, certs, 1)
	assert.Equal(t, "INSTALL-DB", certs[0].Subject.CommonName)

	for _, model := range []string{disklessroot.BootModel, disklessroot.BootModelNBD} {
		certs, err := newInst(model, "file://"+path).resolveInstallerEnrollCerts()
		require.NoError(t, err)
		assert.Empty(t, certs, model)
	}

	certs, err = newInst("", "").resolveInstallerEnrollCerts()
	require.NoError(t, err)
	assert.Empty(t, certs)

	_, err = newInst("", "file://"+path+".absent").resolveInstallerEnrollCerts()
	var ierr *InstallerError
	require.ErrorAs(t, err, &ierr)
	assert.Equal(t, ErrorTypeSecureBoot, ierr.Type)
}

// TestInstall_ChecksTheInstallerCertificateFirst: an install that has to enforce
// Secure Boot with a certificate of the installer it cannot use ends with the
// typed error before the TPM is cleared or the disk is written. Every other
// install reaches the disk, also without the certificate.
func TestInstall_ChecksTheInstallerCertificateFirst(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "valid.crt")
	writeTestCertPEM(t, valid, "INSTALL-DB")
	malformed := filepath.Join(dir, "malformed.crt")
	require.NoError(t, os.WriteFile(malformed, []byte("not a certificate"), 0o644))
	absent := filepath.Join(dir, "absent.crt")

	// The keys directory of a machine without media is below the target's
	// mount point, so a DB key-uri that climbs out of it names a test directory.
	keysDirWith := func(t *testing.T, content string) string {
		keysDir := t.TempDir()
		if content != "" {
			require.NoError(t, os.WriteFile(filepath.Join(keysDir, SecureBootInstallCertFile), []byte(content), 0o644))
		}
		return "file://.." + filepath.Join(keysDir, "DB.key")
	}

	const diskNode = "alpine_start=autoinstall"
	for name, tc := range map[string]struct {
		certURI string
		inKeys  string
		cmdline string
		change  func(*Config)
		refused bool
	}{
		"named and missing":              {certURI: "file://" + absent, refused: true},
		"named and malformed":            {certURI: "file://" + malformed, refused: true},
		"in a KMS and none staged":       {certURI: "kms://platform/installer-cert", refused: true},
		"default and malformed":          {inKeys: "not a certificate", refused: true},
		"default and missing":            {},
		"named and valid":                {certURI: "file://" + valid},
		"named on the target, not there": {certURI: "file://" + targetMountPoint + "/" + filepath.Base(dir) + "/absent.crt"},
		"not to be enforced":             {certURI: "file://" + absent, change: func(c *Config) { c.SecureBoot.Enforce = false }},
		"Secure Boot is off":             {certURI: "file://" + absent, change: func(c *Config) { c.SecureBoot.Enabled = false }},
		"U-Boot":                         {certURI: "file://" + absent, change: func(c *Config) { c.Boot = &BootConfig{Firmware: BootFirmwareUBoot} }},
		"image build":                    {certURI: "file://" + absent, change: func(c *Config) { c.Target = InstallTargetImage }},
		"diskless":                       {certURI: "file://" + absent, cmdline: diskNode + " platform_boot_model=" + disklessroot.BootModel},
	} {
		t.Run(name, func(t *testing.T) {
			cmdline := tc.cmdline
			if cmdline == "" {
				cmdline = diskNode
			}
			r := newInstallRecorder(t, cmdline)
			r.disk.On("CreatePartitionTable", mock.Anything, mock.Anything).Return(errors.New("disk touched")).Maybe()
			r.installer.config.SecureBoot = &SecureBootConfig{
				Enabled:   true,
				Enforce:   true,
				DB:        SecureBootKeyRef{KeyURI: keysDirWith(t, tc.inKeys)},
				InstallDB: SecureBootKeyRef{CertURI: tc.certURI},
			}
			if tc.change != nil {
				tc.change(r.installer.config)
			}

			err := r.installer.Install(context.Background())

			if !tc.refused {
				require.ErrorContains(t, err, "disk touched")
				return
			}
			var installErr *InstallerError
			require.ErrorAs(t, err, &installErr)
			assert.Equal(t, ErrorTypeSecureBoot, installErr.Type)
			assert.Empty(t, *r.modprobes, "the TPM was not cleared")
			r.disk.AssertNotCalled(t, "CreatePartitionTable", mock.Anything, mock.Anything)
			r.os.AssertNotCalled(t, "InstallBase", mock.Anything, mock.Anything)
		})
	}
}

// TestEnforceSecureBoot_ConfiguredInstallerCertificate: a configured
// certificate of the installer that cannot be read reaches the caller as a
// typed error, and the step stops there, before it resolves or writes any key.
// Without a configured certificate, or on a diskless machine, the step goes on
// as before.
func TestEnforceSecureBoot_ConfiguredInstallerCertificate(t *testing.T) {
	dir := t.TempDir()
	malformed := filepath.Join(dir, "malformed.crt")
	require.NoError(t, os.WriteFile(malformed, []byte("not a certificate"), 0o644))
	newInst := func(t *testing.T, bootModel, certURI string) (*installer, string) {
		dbDir := t.TempDir()
		return &installer{
			logger:    logging.DefaultLogger(),
			bootModel: bootModel,
			config: &Config{OS: &OSConfig{Hostname: "test"}, SecureBoot: &SecureBootConfig{
				Enabled: true,
				Enforce: true,
				DB: SecureBootKeyRef{
					KeyConfig: common.KeyConfig{StoreType: "not-a-backend"},
					KeyURI:    "file://" + filepath.Join(dbDir, "DB.key"),
				},
				InstallDB: SecureBootKeyRef{CertURI: certURI},
			}},
		}, dbDir
	}

	for name, uri := range map[string]string{
		"missing":              "file://" + filepath.Join(dir, "absent.crt"),
		"malformed":            "file://" + malformed,
		"kms, and none staged": "kms://platform/installer-cert",
	} {
		t.Run(name, func(t *testing.T) {
			i, dbDir := newInst(t, "", uri)
			var ierr *InstallerError
			require.ErrorAs(t, i.enforceSecureBoot(context.Background(), nil), &ierr)
			assert.Equal(t, ErrorTypeSecureBoot, ierr.Type)
			entries, err := os.ReadDir(dbDir)
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}
	t.Run("none configured", func(t *testing.T) {
		i, _ := newInst(t, "", "")
		require.NoError(t, i.enforceSecureBoot(context.Background(), nil))
	})
	t.Run("diskless", func(t *testing.T) {
		i, _ := newInst(t, disklessroot.BootModel, "file://"+malformed)
		require.NoError(t, i.enforceSecureBoot(context.Background(), nil))
	})
}

// TestFileURIPath covers the case-insensitive file:// scheme extraction and the
// non-file:// (kms://, empty) cases.
func TestFileURIPath(t *testing.T) {
	assert.Equal(t, "/etc/secureboot/PK.crt", fileURIPath("file:///etc/secureboot/PK.crt"))
	assert.Equal(t, "/etc/secureboot/PK.crt", fileURIPath("FILE:///etc/secureboot/PK.crt"))
	assert.Equal(t, "", fileURIPath("kms://platform/secureboot/pk-cert"))
	assert.Equal(t, "", fileURIPath(""))
	assert.Equal(t, "", fileURIPath("file:/"))
}

// TestSecureBootKeysDir verifies the on-node default and the file:// DB key-uri
// override (install-media paths are absent on the test host, so the fallback is
// always taken).
func TestSecureBootKeysDir(t *testing.T) {
	def := &installer{logger: logging.DefaultLogger(), config: &Config{SecureBoot: &SecureBootConfig{}}}
	assert.Equal(t, "/mnt/etc/trusted-platform/secure-boot", def.secureBootKeysDir())

	custom := &installer{logger: logging.DefaultLogger(), config: &Config{SecureBoot: &SecureBootConfig{
		DB: SecureBootKeyRef{KeyURI: "file:///custom/sb/DB.key"},
	}}}
	assert.Equal(t, "/mnt/custom/sb", custom.secureBootKeysDir())
}

// TestSignUKI_DisabledNoop verifies the new gate: signing is skipped (no error,
// no signer resolution) when Secure Boot is nil or disabled.
func TestSignUKI_DisabledNoop(t *testing.T) {
	nilSB := &installer{logger: logging.DefaultLogger(), config: &Config{OS: &OSConfig{}}}
	require.NoError(t, nilSB.signUKI(context.Background(), nil))

	disabled := &installer{
		logger: logging.DefaultLogger(),
		config: &Config{OS: &OSConfig{}, SecureBoot: &SecureBootConfig{Enabled: false}},
	}
	require.NoError(t, disabled.signUKI(context.Background(), nil))
}
