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

package securewipe

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPasses(t *testing.T) {
	names := func(fs []fill) []string {
		out := make([]string, len(fs))
		for i, f := range fs {
			out[i] = f.what
		}
		return out
	}
	assert.Equal(t, []string{"random"}, names(passes(0)), "below one pass is one random pass")
	assert.Equal(t, []string{"random"}, names(passes(PassesNIST)))
	assert.Equal(t, []string{"random", "random"}, names(passes(2)))
	assert.Equal(t, []string{"zeros", "ones", "random"}, names(passes(PassesDoD)))
	assert.Equal(t, []string{"zeros", "ones", "random", "random", "random", "random", "random"}, names(passes(PassesDoDECE)))
}

// secretFile is a regular file of a recognisable pattern, larger than one
// chunk so the chunk loop is exercised.
func secretFile(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "installer.luks")
	secret := bytes.Repeat([]byte("SECRET-KEY-MATERIAL-"), (chunkSize+4096)/20)
	require.NoError(t, os.WriteFile(path, secret, 0o600))
	return path, secret
}

func TestOverwrite(t *testing.T) {
	t.Run("a zeros pass leaves nothing of the original", func(t *testing.T) {
		path, secret := secretFile(t)

		require.NoError(t, overwrite(path, []fill{fillZeros}, func(string) {}))

		got, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Len(t, got, len(secret), "the size is unchanged: no truncate-and-reallocate")
		assert.Equal(t, bytes.Repeat([]byte{0}, len(secret)), got)
	})

	t.Run("a ones pass covers every byte across the chunk boundary", func(t *testing.T) {
		path, secret := secretFile(t)

		require.NoError(t, overwrite(path, []fill{fillOnes}, func(string) {}))

		got, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, bytes.Repeat([]byte{0xFF}, len(secret)), got)
	})

	t.Run("a random pass is not the original and not a pattern", func(t *testing.T) {
		path, secret := secretFile(t)

		require.NoError(t, overwrite(path, []fill{fillRandom}, func(string) {}))

		got, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Len(t, got, len(secret))
		assert.NotEqual(t, secret, got)
		assert.False(t, bytes.Contains(got, []byte("SECRET-KEY-MATERIAL-")), "no fragment of the secret survives")
	})

	t.Run("a missing file fails on the first pass and says which", func(t *testing.T) {
		err := overwrite(filepath.Join(t.TempDir(), "absent"), passes(PassesDoD), func(string) {})

		var pass *PassError
		require.ErrorAs(t, err, &pass)
		assert.Equal(t, 1, pass.Pass)
		assert.Equal(t, PassesDoD, pass.Passes)
		assert.Equal(t, "zeros", pass.What)
	})
}

func TestFile(t *testing.T) {
	t.Run("a regular file is overwritten, removed and reported", func(t *testing.T) {
		path, _ := secretFile(t)
		var lines []string

		err := File(path, PassesDoD, func(s string) { lines = append(lines, s) })

		require.NoError(t, err)
		assert.NoFileExists(t, path)
		joined := strings.Join(lines, "\n")
		assert.Contains(t, joined, "Secure wipe: 3 passes")
		assert.Contains(t, joined, "Pass 1/3: zeros")
		assert.Contains(t, joined, "Pass 2/3: ones")
		assert.Contains(t, joined, "Pass 3/3: random")
		assert.Contains(t, joined, "Removed and synced")
		assert.True(t, strings.Contains(joined, "Filesystem trimmed") || strings.Contains(joined, "TRIM not available here"),
			"TRIM is reported either way; a filesystem that declines it is not a failure: %s", joined)
	})

	t.Run("a nil reporter and fewer than one pass are allowed", func(t *testing.T) {
		path, _ := secretFile(t)

		require.NoError(t, File(path, 0, nil))

		assert.NoFileExists(t, path)
	})

	t.Run("a missing file is a pass error, nothing is removed", func(t *testing.T) {
		err := File(filepath.Join(t.TempDir(), "absent"), PassesNIST, nil)
		assert.True(t, errors.As(err, new(*PassError)))
	})
}

func TestRemove(t *testing.T) {
	t.Run("unlinks and syncs the directory", func(t *testing.T) {
		path, _ := secretFile(t)
		require.NoError(t, remove(path))
		assert.NoFileExists(t, path)
	})

	t.Run("a missing file is a remove error", func(t *testing.T) {
		err := remove(filepath.Join(t.TempDir(), "absent"))
		var rm *RemoveError
		require.ErrorAs(t, err, &rm)
	})
}

func TestTrim(t *testing.T) {
	// A temp dir is tmpfs or a disk filesystem depending on the host, and
	// the test is not root: the ioctl succeeds, the filesystem declines it,
	// or the kernel refuses it for want of CAP_SYS_ADMIN. Anything else is
	// a real error.
	err := trim(t.TempDir())
	if err != nil {
		assert.True(t, IsTrimUnavailable(err), "unexpected FITRIM error: %v", err)
	}
	assert.Error(t, trim(filepath.Join(t.TempDir(), "absent")))
}

// cov964FillError is the error a failing fill returns, so a test can tell
// it apart from any error the filesystem raises.
type cov964FillError struct{}

func (cov964FillError) Error() string { return "fill failed" }

// cov964File is a small regular file under a temp dir.
func cov964File(t *testing.T, flag int) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wipe.bin")
	require.NoError(t, os.WriteFile(path, []byte("SECRET"), 0o600))
	f, err := os.OpenFile(path, flag, 0)
	require.NoError(t, err)
	t.Cleanup(func() { f.Close() })
	return f
}

func TestCov964ErrorMessagesAndUnwrap(t *testing.T) {
	cause := os.ErrPermission
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "a pass error names the pass, the count and the fill",
			err:  &PassError{Pass: 2, Passes: 3, What: "ones", Err: cause},
			want: "securewipe: pass 2/3 (ones): " + cause.Error(),
		},
		{
			name: "a remove error names the path",
			err:  &RemoveError{Path: "/tmp/x.luks", Err: cause},
			want: "securewipe: removing /tmp/x.luks: " + cause.Error(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.err.Error())
			assert.ErrorIs(t, tt.err, cause, "the cause is reachable through Unwrap")
		})
	}
}

func TestCov964WritePassErrors(t *testing.T) {
	failing := fill{what: "failing", fn: func([]byte) error { return cov964FillError{} }}

	t.Run("a fill that fails stops the pass with its error", func(t *testing.T) {
		f := cov964File(t, os.O_WRONLY)

		err := writePass(f, 6, failing, make([]byte, 4))

		assert.ErrorIs(t, err, cov964FillError{})
	})

	t.Run("a file not open for writing fails the write", func(t *testing.T) {
		f := cov964File(t, os.O_RDONLY)

		err := writePass(f, 6, fillZeros, make([]byte, 4))

		require.Error(t, err)
		assert.NotErrorIs(t, err, cov964FillError{})
		got, readErr := os.ReadFile(f.Name())
		require.NoError(t, readErr)
		assert.Equal(t, []byte("SECRET"), got, "nothing was written")
	})

	t.Run("a closed file fails the seek", func(t *testing.T) {
		f := cov964File(t, os.O_WRONLY)
		require.NoError(t, f.Close())

		err := writePass(f, 6, fillZeros, make([]byte, 4))

		assert.ErrorIs(t, err, os.ErrClosed)
	})

	t.Run("an empty file writes nothing and syncs", func(t *testing.T) {
		f := cov964File(t, os.O_WRONLY)

		assert.NoError(t, writePass(f, 0, failing, make([]byte, 4)), "no chunk, so the fill never runs")
	})
}

func TestCov964OverwriteReportsFailingPass(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wipe.bin")
	require.NoError(t, os.WriteFile(path, []byte("SECRET"), 0o600))
	failing := fill{what: "failing", fn: func([]byte) error { return cov964FillError{} }}
	var lines []string

	err := overwrite(path, []fill{fillZeros, failing}, func(s string) { lines = append(lines, s) })

	var pass *PassError
	require.ErrorAs(t, err, &pass)
	assert.Equal(t, 2, pass.Pass)
	assert.Equal(t, 2, pass.Passes)
	assert.Equal(t, "failing", pass.What)
	assert.ErrorIs(t, err, cov964FillError{})
	assert.Equal(t, []string{"Pass 1/2: zeros", "Pass 2/2: failing"}, lines)
}

func TestCov964RemoveNonEmptyDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "k"), []byte("x"), 0o600))

	err := remove(dir)

	var rm *RemoveError
	require.ErrorAs(t, err, &rm)
	assert.Equal(t, dir, rm.Path)
	assert.DirExists(t, dir, "a failed unlink leaves the target in place")
}

func TestCov964IsTrimUnavailable(t *testing.T) {
	assert.False(t, IsTrimUnavailable(os.ErrNotExist), "a missing directory is a real error")
	assert.False(t, IsTrimUnavailable(cov964FillError{}))
}
