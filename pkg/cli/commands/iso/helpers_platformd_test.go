package iso

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withSiblingPlatformd places a platformd file beside the test binary, where
// siblingPlatformdBinary looks, and removes it when the test ends.
func withSiblingPlatformd(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	require.NoError(t, err)
	self, err = filepath.EvalSymlinks(self)
	require.NoError(t, err)
	path := filepath.Join(filepath.Dir(self), "platformd")
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/true\n"), 0o700))
	t.Cleanup(func() { os.Remove(path) })
	return path
}

func TestCoverage964_SiblingPlatformdBinary(t *testing.T) {
	_, err := siblingPlatformdBinary()
	var msgErr *MessageError
	require.ErrorAs(t, err, &msgErr, "no platformd beside the binary")
	assert.Contains(t, msgErr.Msg, "platformd binary not found")

	want := withSiblingPlatformd(t)
	got, err := siblingPlatformdBinary()
	require.NoError(t, err)
	assert.Equal(t, want, got)
}
