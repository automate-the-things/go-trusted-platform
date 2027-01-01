package uki

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeObjcopy writes a shell script standing in for objcopy: it records its
// arguments and copies the input file (second-to-last argument) to the output
// file (last argument), or exits non-zero when fail is set.
func fakeObjcopy(t *testing.T, fail bool) (path, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "objcopy")
	argsFile = filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\n"
	if fail {
		script += "echo objcopy-boom >&2\nexit 3\n"
	} else {
		script += "for a; do in=$out; out=$a; done\ncp \"$in\" \"$out\"\n"
	}
	require.NoError(t, os.WriteFile(path, []byte(script), 0o700))
	return path, argsFile
}

func newTestObjcopyBuilder(t *testing.T, objcopyPath string) *objcopyBuilder {
	t.Helper()
	b := NewObjcopyBuilder(testLogger(t)).(*objcopyBuilder)
	b.objcopyPath = objcopyPath
	return b
}

func TestObjcopyBuilder_Build_PassesSectionsInBootOrder(t *testing.T) {
	path, argsFile := fakeObjcopy(t, false)
	b := newTestObjcopyBuilder(t, path)
	require.NoError(t, b.AddSection(".custom", []byte("CUSTOM")))

	var out bytes.Buffer
	require.NoError(t, b.Build(fullUKI(), &out))
	// The fake objcopy copies its input, the kernel, to the output.
	assert.Equal(t, "KERNEL", out.String())

	recorded, err := os.ReadFile(argsFile)
	require.NoError(t, err)
	var order []string
	for _, arg := range strings.Split(string(recorded), "\n") {
		// Each section's --change-section-vma value is "<name>=0".
		if strings.HasPrefix(arg, ".") && strings.HasSuffix(arg, "=0") {
			order = append(order, strings.TrimSuffix(arg, "=0"))
		}
	}
	assert.Equal(t,
		[]string{".osrel", ".cmdline", ".ucode", ".splash", ".initrd", ".dtb", ".sbat", ".custom"},
		order)
}

func TestObjcopyBuilder_Build_Errors(t *testing.T) {
	okPath, _ := fakeObjcopy(t, false)
	tests := []struct {
		name    string
		mutate  func(u *UKI)
		output  io.Writer
		wantMsg string
	}{
		{"kernel read", func(u *UKI) { u.Kernel = failingReader{} }, nil, "failed to read kernel"},
		{"initramfs read", func(u *UKI) { u.Initramfs = failingReader{} }, nil, "failed to read initramfs"},
		{"microcode read", func(u *UKI) { u.Microcode = failingReader{} }, nil, "failed to read microcode"},
		{"splash read", func(u *UKI) { u.Splash = failingReader{} }, nil, "failed to read splash"},
		{"device tree read", func(u *UKI) { u.DeviceTree = failingReader{} }, nil, "failed to read device tree"},
		{"output write", func(u *UKI) {}, failingWriter{}, "failed to write UKI"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := fullUKI()
			tt.mutate(u)
			out := tt.output
			if out == nil {
				out = &bytes.Buffer{}
			}
			err := newTestObjcopyBuilder(t, okPath).Build(u, out)
			require.ErrorIs(t, err, errTestRead)
			assert.Contains(t, err.Error(), tt.wantMsg)
		})
	}
}

func TestObjcopyBuilder_Build_CommandFails(t *testing.T) {
	path, _ := fakeObjcopy(t, true)
	err := newTestObjcopyBuilder(t, path).Build(fullUKI(), &bytes.Buffer{})
	var cmdErr *CommandOutputError
	require.ErrorAs(t, err, &cmdErr)
	assert.Equal(t, "objcopy failed", cmdErr.Msg)
	assert.Contains(t, cmdErr.Detail, "objcopy-boom")
}

func TestObjcopyBuilder_BuildFile(t *testing.T) {
	okPath, _ := fakeObjcopy(t, false)
	b := newTestObjcopyBuilder(t, okPath)
	path := filepath.Join(t.TempDir(), "uki.efi")

	require.NoError(t, b.BuildFile(fullUKI(), path))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "KERNEL", string(data))
}

func TestObjcopyBuilder_BuildFile_Errors(t *testing.T) {
	failPath, _ := fakeObjcopy(t, true)
	b := newTestObjcopyBuilder(t, failPath)

	t.Run("create fails", func(t *testing.T) {
		err := b.BuildFile(fullUKI(), filepath.Join(t.TempDir(), "missing-dir", "uki.efi"))
		require.ErrorIs(t, err, os.ErrNotExist)
		assert.Contains(t, err.Error(), "failed to create output file")
	})

	t.Run("build fails and removes the file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "uki.efi")
		err := b.BuildFile(fullUKI(), path)
		var cmdErr *CommandOutputError
		require.ErrorAs(t, err, &cmdErr)
		_, statErr := os.Stat(path)
		assert.ErrorIs(t, statErr, os.ErrNotExist)
	})
}
