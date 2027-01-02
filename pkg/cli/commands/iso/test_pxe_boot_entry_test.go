package iso

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withPXEFlags sets the PXE command's package-level flags for one test and
// restores them afterwards.
func withPXEFlags(t *testing.T, kernel, initrd, args, iso, workDir string) {
	t.Helper()
	k, i, a, s, w := pxeKernel, pxeInitrd, pxeArgs, pxeISO, pxeWorkDir
	pxeKernel, pxeInitrd, pxeArgs, pxeISO, pxeWorkDir = kernel, initrd, args, iso, workDir
	t.Cleanup(func() { pxeKernel, pxeInitrd, pxeArgs, pxeISO, pxeWorkDir = k, i, a, s, w })
}

func TestCoverage964_ResolveBootEntry(t *testing.T) {
	logger := createTestLogger(false)

	t.Run("kernel and initrd with explicit args", func(t *testing.T) {
		withPXEFlags(t, "http://k", "http://i", "console=ttyS0", "", "")
		entry, err := resolveBootEntry(logger)
		require.NoError(t, err)
		assert.Equal(t, "custom", entry.Name)
		assert.Equal(t, "http://k", entry.Kernel)
		assert.Equal(t, "http://i", entry.Initrd)
		assert.Equal(t, "console=ttyS0", entry.Args)
	})

	t.Run("kernel and initrd take default args", func(t *testing.T) {
		withPXEFlags(t, "http://k", "http://i", "", "", "")
		entry, err := resolveBootEntry(logger)
		require.NoError(t, err)
		assert.Contains(t, entry.Args, "console=ttyS0,115200")
	})

	tests := []struct {
		name               string
		kernel, initrd, is string
		msg                string
	}{
		{"kernel without initrd", "http://k", "", "", "both --kernel and --initrd must be specified together"},
		{"initrd without kernel", "", "http://i", "", "both --kernel and --initrd must be specified together"},
		{"nothing to boot", "", "", "", "must specify either --iso or (--kernel and --initrd)"},
		{"missing ISO", "", "", "/nonexistent/alpine.iso", "ISO file not found: /nonexistent/alpine.iso"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withPXEFlags(t, tt.kernel, tt.initrd, "", tt.is, t.TempDir())
			_, err := resolveBootEntry(logger)
			var msgErr *MessageError
			require.ErrorAs(t, err, &msgErr)
			assert.Equal(t, tt.msg, msgErr.Msg)
		})
	}

	t.Run("work directory under a file", func(t *testing.T) {
		dir := t.TempDir()
		iso := filepath.Join(dir, "alpine.iso")
		require.NoError(t, os.WriteFile(iso, []byte("not an iso"), 0o600))
		withPXEFlags(t, "", "", "", iso, filepath.Join(iso, "work"))
		_, err := resolveBootEntry(logger)
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "failed to create extraction directory", wrapped.Msg)
	})
}

func TestCoverage964_ExtractISOContentsRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	iso := filepath.Join(dir, "garbage.iso")
	require.NoError(t, os.WriteFile(iso, []byte("not an iso"), 0o600))

	err := extractISOContents(iso, filepath.Join(dir, "out"))
	var wrapped *WrappedError
	require.ErrorAs(t, err, &wrapped)
	assert.Equal(t, "failed to extract ISO (tried 7z, bsdtar)", wrapped.Msg)

	err = extractISOContents(iso, filepath.Join(iso, "out"))
	require.ErrorAs(t, err, &wrapped)
	assert.Equal(t, "failed to create destination directory", wrapped.Msg)
}
