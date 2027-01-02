package vtpm

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/require"
)

// writeBundleManifest writes the manifest that makes a bundle exist on disk.
func writeBundleManifest(t *testing.T, cfg *Config, id string) {
	t.Helper()
	writeBundleManifestJSON(t, cfg, id, `{"version":"1.0","tenant_id":"tenant-a","id":"`+id+`","hostname":"vm-964","ek_algorithm":"RSA"}`)
}

// writeBundleManifestJSON writes the given manifest document into the
// bundle directory of id, creating its tpm state directory.
func writeBundleManifestJSON(t *testing.T, cfg *Config, id, document string) {
	t.Helper()

	bundlePath := cfg.BundlePath(id)
	require.NoError(t, os.MkdirAll(filepath.Join(bundlePath, "tpm"), 0700))
	manifest := []byte(document)
	require.NoError(t, os.WriteFile(filepath.Join(bundlePath, "manifest.json"), manifest, 0600))
}

func TestCoverage964_ServiceStorageErrors(t *testing.T) {
	ctx := tenantCtx()
	cfg := createTestConfig(t)
	service, err := NewService(cfg, logging.DefaultLogger(), &mockCA{})
	require.NoError(t, err)

	t.Run("bundle filter by device profile", func(t *testing.T) {
		writeBundleManifest(t, cfg, "profile-964")
		bundles, err := service.ListBundles(ctx, &ListOptions{DeviceProfileID: 7})
		require.NoError(t, err)
		require.Empty(t, bundles)
	})
	t.Run("unreadable bundle manifest", func(t *testing.T) {
		require.NoError(t, os.MkdirAll(filepath.Join(cfg.BundlePath("dir-964"), "manifest.json"), 0700))
		_, err := service.GetBundle(ctx, "dir-964")
		var manifestErr ErrInvalidManifest
		require.ErrorAs(t, err, &manifestErr)
	})
	t.Run("unreadable template manifest", func(t *testing.T) {
		require.NoError(t, os.MkdirAll(filepath.Join(cfg.TemplatePath(testTenant, "dir-964"), "manifest.json"), 0700))
		_, err := service.GetTemplate(ctx, "dir-964")
		var manifestErr ErrInvalidManifest
		require.ErrorAs(t, err, &manifestErr)
	})
	t.Run("listing directories that are files", func(t *testing.T) {
		for _, dir := range []string{cfg.BundlesDir(), cfg.TemplatesDir()} {
			require.NoError(t, os.RemoveAll(dir))
			require.NoError(t, os.WriteFile(dir, nil, 0600))
		}
		var wrapped *WrappedError

		_, err := service.ListBundles(ctx, nil)
		require.ErrorAs(t, err, &wrapped)
		require.Equal(t, "failed to list bundles", wrapped.Msg)

		_, err = service.ListTemplates(ctx)
		require.ErrorAs(t, err, &wrapped)
		require.Equal(t, "failed to list templates", wrapped.Msg)
	})
}

func TestCoverage964_FileChecksumOfDirectory(t *testing.T) {
	sum, err := fileChecksum(t.TempDir())
	require.Error(t, err)
	require.Empty(t, sum)
}
