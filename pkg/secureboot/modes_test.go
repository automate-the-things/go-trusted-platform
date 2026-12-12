package secureboot

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wideKeyModes walks root and lists every directory that is not 0700 and
// every file that is not 0600: the keys directory holds the PK, KEK and db
// private keys.
func wideKeyModes(t *testing.T, root string) []string {
	t.Helper()
	var wide []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		want := fs.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if got := info.Mode().Perm(); got != want {
			wide = append(wide, path+" "+strconv.FormatUint(uint64(got), 8))
		}
		return nil
	})
	require.NoError(t, err)
	return wide
}

func TestWideKeyModes_ReportsAWiderMode(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "PK.crt"), []byte("x"), 0o600))
	assert.Empty(t, wideKeyModes(t, root))

	require.NoError(t, os.Chmod(filepath.Join(root, "PK.crt"), 0o644))
	assert.Len(t, wideKeyModes(t, root), 1)
}

// TestGenerateAll_KeysDirIsPrivate generates the keys into a pre-existing
// 0755 keys directory: it comes back 0700 and every file in it 0600.
func TestGenerateAll_KeysDirIsPrivate(t *testing.T) {
	keysDir := filepath.Join(t.TempDir(), "keys")
	require.NoError(t, os.Mkdir(keysDir, 0o755))
	require.NoError(t, os.Chmod(keysDir, 0o755))

	km, err := NewXKMSManager(&XKMSConfig{
		KeysDir:    keysDir,
		Backend:    BackendFile,
		CommonName: "Test Platform",
		KeySize:    2048,
		ValidYears: 1,
		ExportKeys: true,
	}, nil)
	require.NoError(t, err)
	defer km.Close()

	require.NoError(t, km.GenerateAll(context.Background()))

	paths := km.GetKeyPaths()
	require.FileExists(t, paths.PKCert)
	assert.Empty(t, wideKeyModes(t, keysDir))
}

// TestWriteCertificate_NarrowsAnExistingFile proves a certificate written
// over an existing 0644 file comes back 0600.
func TestWriteCertificate_NarrowsAnExistingFile(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "PK"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "PK.crt")
	require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
	require.NoError(t, os.Chmod(path, 0o644))

	require.NoError(t, writeCertificate(cert, path))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
}
