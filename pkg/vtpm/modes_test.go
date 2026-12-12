package vtpm

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wideBundleModes walks root and lists every directory that is not 0700
// and every file that is not 0600: a bundle holds the TPM state and the
// Secure Boot private keys.
func wideBundleModes(t *testing.T, root string) []string {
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

func TestWideBundleModes_ReportsAWiderMode(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "PK.key"), []byte("x"), 0o600))
	assert.Empty(t, wideBundleModes(t, root))

	require.NoError(t, os.Mkdir(filepath.Join(root, "ovmf"), 0o755))
	require.NoError(t, os.Chmod(filepath.Join(root, "ovmf"), 0o755))
	assert.Len(t, wideBundleModes(t, root), 1)
}

// TestCopyDir_BundleIsPrivate copies an 0755/0644 template tree into a new
// directory and into a pre-existing 0755 one: both come back as 0700
// directories and 0600 files.
func TestCopyDir_BundleIsPrivate(t *testing.T) {
	src := filepath.Join(t.TempDir(), "secure-boot-keys")
	require.NoError(t, os.MkdirAll(filepath.Join(src, "certs"), 0o755))
	require.NoError(t, os.Chmod(src, 0o755))
	require.NoError(t, os.Chmod(filepath.Join(src, "certs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(src, "PK.key"), []byte("pk"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(src, "certs", "PK.pem"), []byte("pk"), 0o644))
	require.NoError(t, os.Chmod(filepath.Join(src, "PK.key"), 0o644))
	require.NoError(t, os.Chmod(filepath.Join(src, "certs", "PK.pem"), 0o644))

	s := &Service{}

	fresh := filepath.Join(t.TempDir(), "bundle")
	require.NoError(t, os.Mkdir(fresh, 0o700))
	dst := filepath.Join(fresh, "secure-boot-keys")
	require.NoError(t, s.copyDir(src, dst))
	assert.Empty(t, wideBundleModes(t, fresh))

	existing := filepath.Join(t.TempDir(), "bundle")
	require.NoError(t, os.Mkdir(existing, 0o700))
	dst = filepath.Join(existing, "secure-boot-keys")
	require.NoError(t, os.MkdirAll(filepath.Join(dst, "certs"), 0o755))
	require.NoError(t, os.Chmod(dst, 0o755))
	require.NoError(t, os.Chmod(filepath.Join(dst, "certs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dst, "PK.key"), []byte("old"), 0o644))
	require.NoError(t, os.Chmod(filepath.Join(dst, "PK.key"), 0o644))
	require.NoError(t, s.copyDir(src, dst))
	assert.Empty(t, wideBundleModes(t, existing))
	data, err := os.ReadFile(filepath.Join(dst, "PK.key"))
	require.NoError(t, err)
	assert.Equal(t, "pk", string(data))
}
