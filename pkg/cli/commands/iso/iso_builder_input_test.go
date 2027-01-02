package iso

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoverage964_ResolveWebUIPath(t *testing.T) {
	logger := createTestLogger(false)

	t.Run("explicit path that exists", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ui.tar.gz")
		require.NoError(t, os.WriteFile(path, []byte("ui"), 0o600))
		got, err := resolveWebUIPath(logger, path)
		require.NoError(t, err)
		assert.Equal(t, path, got)
	})

	t.Run("explicit path that is missing", func(t *testing.T) {
		_, err := resolveWebUIPath(logger, filepath.Join(t.TempDir(), "absent"))
		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr)
		assert.Contains(t, msgErr.Msg, "specified WebUI path not found")
	})

	t.Run("tarball in the working directory", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "public_html.tar.gz"), []byte("ui"), 0o600))
		t.Chdir(dir)
		got, err := resolveWebUIPath(logger, "")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, "public_html.tar.gz"), got)
	})

	t.Run("non-empty directory in the working directory", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "public_html"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "public_html", "index.html"), []byte("ui"), 0o600))
		t.Chdir(dir)
		got, err := resolveWebUIPath(logger, "")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, "public_html"), got)
	})
}

func TestCoverage964_BuildCustomISORejectsBadInput(t *testing.T) {
	logger := createTestLogger(false)
	ctx := context.Background()
	dir := t.TempDir()

	t.Run("work directory under a file", func(t *testing.T) {
		file := filepath.Join(dir, "file")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		err := BuildCustomISO(ctx, logger, &ISOBuilderConfig{WorkDir: filepath.Join(file, "work")})
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "failed to create work directory", wrapped.Msg)
	})

	t.Run("missing platformd binary", func(t *testing.T) {
		err := BuildCustomISO(ctx, logger, &ISOBuilderConfig{
			WorkDir:         filepath.Join(dir, "work"),
			PlatformdBinary: filepath.Join(dir, "absent", "platformd"),
		})
		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr)
		assert.Contains(t, msgErr.Msg, "platformd binary not found")
	})

	t.Run("platformctl is not platformd", func(t *testing.T) {
		ctl := filepath.Join(dir, "platformctl")
		require.NoError(t, os.WriteFile(ctl, nil, 0o700))
		err := BuildCustomISO(ctx, logger, &ISOBuilderConfig{
			WorkDir:         filepath.Join(dir, "work"),
			PlatformdBinary: ctl,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "platformctl")
	})

	t.Run("missing WebUI path", func(t *testing.T) {
		platformd := filepath.Join(dir, "platformd")
		require.NoError(t, os.WriteFile(platformd, nil, 0o700))
		err := BuildCustomISO(ctx, logger, &ISOBuilderConfig{
			WorkDir:         filepath.Join(dir, "work"),
			PlatformdBinary: platformd,
			PlatformType:    "server",
			WebUIPath:       filepath.Join(dir, "absent-ui"),
		})
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "failed to resolve WebUI", wrapped.Msg)
	})
}
