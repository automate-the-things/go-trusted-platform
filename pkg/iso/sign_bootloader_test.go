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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode/authenticodetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/secureboot"
)

// TestMediaSigningEnabled pins the predicate that CopySecureBootKeys and
// signISOBootloader share.
//
// It is extracted precisely so those two cannot drift: one demands the key
// material and the other consumes it, and a build that demanded keys without
// using them -- or worse, used them without demanding them -- would be the
// two-lists-that-must-agree defect. If this table changes, both behaviours
// change together, which is the point.
func TestMediaSigningEnabled(t *testing.T) {
	for _, tc := range []struct {
		name       string
		secureBoot bool
		known      bool
		signing    bool
		want       bool
	}{
		{"secure boot off is never media signing", false, true, true, false},
		{"secure boot off, nothing known", false, false, false, false},
		{"secure boot on, overrides not yet applied, assumed signing", true, false, false, true},
		{"secure boot on, finalized config signs", true, true, true, true},
		{"secure boot on, finalized config does not sign (remote/KMS)", true, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Customizer{
				config:              &PlatformISOConfig{Security: SecurityConfig{SecureBoot: tc.secureBoot}},
				sbMediaSigningKnown: tc.known,
				sbMediaSigning:      tc.signing,
			}
			assert.Equal(t, tc.want, c.mediaSigningEnabled())
		})
	}
}

// signingKeysDir is the build host's keys directory of the media at isoDir. It
// lies beside the media: the installer's private key is never on it.
func signingKeysDir(isoDir string) string { return isoDir + "-keys" }

// writeSigningPair writes a usable DB pair and a usable installer pair into
// dir. The installer's certificate is of another key when mismatch is set.
func writeSigningPair(t *testing.T, dir string, mismatch bool) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))
	writeNamedPair(t, dir, "DB", false)
	writeNamedPair(t, dir, "INSTALL-DB", mismatch)
}

func writeNamedPair(t *testing.T, dir, name string, mismatch bool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	certKey := key
	if mismatch {
		certKey, err = rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test " + name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &certKey.PublicKey, certKey)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(filepath.Join(dir, name+".key"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, name+".crt"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
}

func newSigningCustomizer(t *testing.T, isoDir string, secureBoot bool) *Customizer {
	t.Helper()
	return &Customizer{
		logger: logging.DefaultLogger(),
		config: &PlatformISOConfig{
			Security:    SecurityConfig{SecureBoot: secureBoot},
			Directories: DirectoryConfig{ISO: isoDir, Keys: signingKeysDir(isoDir)},
		},
		sbMediaSigningKnown: true,
		sbMediaSigning:      secureBoot,
	}
}

// TestSignISOBootloader_NoOpWithoutMediaSigning verifies the build that never
// asked for Secure Boot is untouched -- no key material required, and the
// bootloader left byte-identical.
func TestSignISOBootloader_NoOpWithoutMediaSigning(t *testing.T) {
	isoDir := t.TempDir()
	efiPath := filepath.Join(isoDir, "bootx64.efi")
	require.NoError(t, os.WriteFile(efiPath, []byte("not a PE, and never read"), 0o644))

	c := newSigningCustomizer(t, isoDir, false)

	require.NoError(t, c.signISOBootloader(context.Background(), efiPath),
		"a build without media signing must not require signing material")

	data, err := os.ReadFile(efiPath)
	require.NoError(t, err)
	assert.Equal(t, "not a PE, and never read", string(data),
		"the bootloader must be untouched when signing is not requested")
}

// TestSignISOBootloader_FailsClosed is the security assertion.
//
// When the build signs with media-staged keys, an ISO whose bootloader could
// not be signed must FAIL THE BUILD. Emitting it would produce media that is
// silently rejected by enforcing firmware at boot -- the exact failure #59
// exists to remove, reintroduced as a warning nobody reads.
func TestSignISOBootloader_FailsClosed(t *testing.T) {
	t.Run("staged key material missing", func(t *testing.T) {
		isoDir := t.TempDir()
		efiPath := filepath.Join(isoDir, "bootx64.efi")
		require.NoError(t, os.WriteFile(efiPath, []byte("pe"), 0o644))

		c := newSigningCustomizer(t, isoDir, true)

		err := c.signISOBootloader(context.Background(), efiPath)
		require.Error(t, err, "media signing with no staged DB pair must fail the build, not warn")
		assert.Contains(t, err.Error(), "signer could not be built")
		var missing *InstallerKeyMissingError
		require.ErrorAs(t, err, &missing)
	})

	t.Run("only the DB pair is there", func(t *testing.T) {
		isoDir := t.TempDir()
		efiPath := filepath.Join(isoDir, "bootx64.efi")
		image := authenticodetest.MinimalPE(authenticodetest.MachineARM64)
		require.NoError(t, os.WriteFile(efiPath, image, 0o644))
		require.NoError(t, os.MkdirAll(signingKeysDir(isoDir), 0o755))
		writeNamedPair(t, signingKeysDir(isoDir), "DB", false)

		c := newSigningCustomizer(t, isoDir, true)

		var missing *InstallerKeyMissingError
		require.ErrorAs(t, c.signISOBootloader(context.Background(), efiPath), &missing,
			"the DB key never stands in for the installer's")
		data, err := os.ReadFile(efiPath)
		require.NoError(t, err)
		assert.Equal(t, image, data)
	})

	t.Run("staged pair is mismatched", func(t *testing.T) {
		isoDir := t.TempDir()
		efiPath := filepath.Join(isoDir, "bootx64.efi")
		require.NoError(t, os.WriteFile(efiPath, []byte("pe"), 0o644))
		writeSigningPair(t, signingKeysDir(isoDir), true)

		c := newSigningCustomizer(t, isoDir, true)

		err := c.signISOBootloader(context.Background(), efiPath)
		require.Error(t, err, "a cert that does not match the key must fail the build")
		assert.Contains(t, err.Error(), "signer could not be built")
	})

	t.Run("bootloader is not a valid PE", func(t *testing.T) {
		isoDir := t.TempDir()
		efiPath := filepath.Join(isoDir, "bootx64.efi")
		require.NoError(t, os.WriteFile(efiPath, []byte("definitely not a PE binary"), 0o644))
		writeSigningPair(t, signingKeysDir(isoDir), false)

		c := newSigningCustomizer(t, isoDir, true)

		err := c.signISOBootloader(context.Background(), efiPath)
		require.Error(t, err, "an unsignable bootloader must fail the build rather than ship unsigned")
	})
}

// TestSignISOBootloader_UsesTheBakedFilenames verifies the staged filenames the
// baked config names are honoured, not the DB.key/DB.crt default. A build whose
// config references custom.key must sign with custom.key or fail -- silently
// falling back to the default pair would sign with the wrong key and produce
// media the target's enrolled DB does not trust.
func TestSignISOBootloader_UsesTheBakedFilenames(t *testing.T) {
	isoDir := t.TempDir()
	efiPath := filepath.Join(isoDir, "bootx64.efi")
	require.NoError(t, os.WriteFile(efiPath, []byte("pe"), 0o644))

	// Stage the DEFAULT pair, then ask for a custom one that is not there.
	writeSigningPair(t, signingKeysDir(isoDir), false)

	c := newSigningCustomizer(t, isoDir, true)
	c.sbMediaKeyFile, c.sbMediaCertFile = "custom.key", "custom.crt"

	err := c.signISOBootloader(context.Background(), efiPath)
	require.Error(t, err,
		"the configured filenames must be used; falling back to DB.key would sign with the wrong key")

	c = newSigningCustomizer(t, isoDir, true)
	c.sbInstallDBRef.KeyURI = "file://" + SecureBootKeysMediaDir + "/custom.key"
	var missing *InstallerKeyMissingError
	require.ErrorAs(t, c.signISOBootloader(context.Background(), efiPath), &missing)
	assert.Equal(t, filepath.Join(signingKeysDir(isoDir), "custom.key"), missing.Path,
		"the installer's configured filename is used, not INSTALL-DB.key")
}

// TestISOUKI_SignedWithTheInstallersKey: the boot image of the medium verifies
// against the certificate of the installer and not against the one for the
// images that run, whichever place the DB key has.
func TestISOUKI_SignedWithTheInstallersKey(t *testing.T) {
	verifies := func(t *testing.T, isoDir string) {
		t.Helper()
		boot := filepath.Join(isoDir, "efi", "boot", "bootx64.efi")
		// The signature is valid for the certificate it carries, and firmware
		// boots the image when that certificate is in db.
		verifier := authenticode.NewVerifier(context.Background(), nil)
		require.NoError(t, verifier.VerifyFile(boot))
		signedBy, err := verifier.ExtractCertificateFile(boot)
		require.NoError(t, err)
		assert.True(t, signedBy.Equal(readCert(t, filepath.Join(signingKeysDir(isoDir), "INSTALL-DB.crt"))))
		assert.False(t, signedBy.Equal(readCert(t, filepath.Join(signingKeysDir(isoDir), "DB.crt"))),
			"a node that trusts only what runs refuses the installer")
	}

	t.Run("the DB key is on the media", func(t *testing.T) {
		fakeEFIImageTools(t)
		isoDir, _, _ := stageUKIMedia(t)
		require.NoError(t, newUKICustomizer(t, isoDir).UpdateEFIBootloader(context.Background()))
		verifies(t, isoDir)
	})

	t.Run("the DB key is in the KMS and the installer's key is named", func(t *testing.T) {
		fakeEFIImageTools(t)
		isoDir, _, _ := stageUKIMedia(t)
		c := newUKICustomizer(t, isoDir)
		c.sbMediaSigning = false
		c.sbDBRef.KeyURI = "kms://platform/db"
		c.sbInstallDBRef.KeyURI = "file://" + filepath.Join(signingKeysDir(isoDir), "INSTALL-DB.key")
		require.NoError(t, c.UpdateEFIBootloader(context.Background()))
		verifies(t, isoDir)
	})

	t.Run("the DB certificate is in the KMS and no file has it", func(t *testing.T) {
		fakeEFIImageTools(t)
		for _, certURI := range []string{"", "kms://platform/db"} {
			isoDir, _, _ := stageUKIMedia(t)
			c := newUKICustomizer(t, isoDir)
			c.sbMediaSigning = false
			c.sbDBRef = installer.SecureBootKeyRef{KeyURI: "kms://platform/db", CertURI: certURI}
			certFile := filepath.Join(signingKeysDir(isoDir), "DB.crt")
			require.NoError(t, os.Remove(certFile))

			var unreadable *DBCertificateUnreadableError
			require.ErrorAs(t, c.UpdateEFIBootloader(context.Background()), &unreadable, "the two keys were not compared")
			assert.Equal(t, certFile, unreadable.Path)
			assert.Contains(t, unreadable.Error(), "put the DB certificate in the keys directory as "+certFile)
		}
	})

	t.Run("the DB certificate is in the KMS and pinned", func(t *testing.T) {
		fakeEFIImageTools(t)
		build := func(t *testing.T, pinned string) (string, error) {
			isoDir, _, _ := stageUKIMedia(t)
			sum := sha256.Sum256(readCert(t, filepath.Join(signingKeysDir(isoDir), pinned)).Raw)
			c := newUKICustomizer(t, isoDir)
			c.sbMediaSigning = false
			c.sbDBRef = installer.SecureBootKeyRef{KeyURI: "kms://platform/db", CertURI: "kms://platform/db#sha256=" + hex.EncodeToString(sum[:])}
			return isoDir, c.UpdateEFIBootloader(context.Background())
		}

		isoDir, err := build(t, "DB.crt")
		require.NoError(t, err)
		verifies(t, isoDir)

		_, err = build(t, "INSTALL-DB.crt")
		var other *secureboot.CertPinError
		require.ErrorAs(t, err, &other, "DB.crt is not the certificate of the KMS key")
		assert.ErrorContains(t, err, "DB.crt against secure-boot.db.cert-uri")
	})

	t.Run("the DB key is in the KMS and the installer signs with it", func(t *testing.T) {
		fakeEFIImageTools(t)
		for _, certURI := range []string{"", "file://" + SecureBootKeysMediaDir + "/DB.crt"} {
			isoDir, _, _ := stageUKIMedia(t)
			c := newUKICustomizer(t, isoDir)
			c.sbMediaSigning = false
			c.sbDBRef = installer.SecureBootKeyRef{KeyURI: "kms://platform/db", CertURI: certURI}
			c.sbInstallDBRef = installer.SecureBootKeyRef{
				KeyURI:  "file://" + SecureBootKeysMediaDir + "/DB.key",
				CertURI: "file://" + SecureBootKeysMediaDir + "/DB.crt",
			}
			var oneKey *OneKeyForBothUsesError
			require.ErrorAs(t, c.UpdateEFIBootloader(context.Background()), &oneKey)
		}
	})

	t.Run("the DB key is in the KMS and no installer key is named", func(t *testing.T) {
		fakeEFIImageTools(t)
		isoDir, _, _ := stageUKIMedia(t)
		c := newUKICustomizer(t, isoDir)
		c.sbMediaSigning = false
		c.sbDBRef.KeyURI = "kms://platform/db"
		require.NoError(t, os.Remove(filepath.Join(signingKeysDir(isoDir), "INSTALL-DB.key")))
		boot := filepath.Join(isoDir, "efi", "boot", "bootx64.efi")
		before, err := os.ReadFile(boot)
		require.NoError(t, err)

		var missing *InstallerKeyMissingError
		require.ErrorAs(t, c.UpdateEFIBootloader(context.Background()), &missing)
		assert.Equal(t, filepath.Join(signingKeysDir(isoDir), "INSTALL-DB.key"), missing.Path)
		after, err := os.ReadFile(boot)
		require.NoError(t, err)
		assert.Equal(t, before, after, "no boot image is made")

		// Without Secure Boot the medium needs no key.
		c.config.Security.SecureBoot = false
		assert.False(t, c.mediumSigned())
	})

	t.Run("one key for both uses is refused", func(t *testing.T) {
		fakeEFIImageTools(t)
		isoDir, _, _ := stageUKIMedia(t)
		c := newUKICustomizer(t, isoDir)
		c.sbInstallDBRef.KeyURI = "file://" + SecureBootKeysMediaDir + "/DB.key"
		c.sbInstallDBRef.CertURI = "file://" + SecureBootKeysMediaDir + "/DB.crt"
		var oneKey *OneKeyForBothUsesError
		require.ErrorAs(t, c.UpdateEFIBootloader(context.Background()), &oneKey)
	})
}
