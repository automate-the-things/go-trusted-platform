package uki

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode/authenticodetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewBuilder(t *testing.T) {
	logger := testLogger(t)
	b := NewBuilder(logger)
	require.NotNil(t, b)

	impl, ok := b.(*builder)
	require.True(t, ok)
	assert.Equal(t, ArchX86_64, impl.arch)
	assert.Equal(t, DefaultStubPath, impl.stubPath)
	assert.Equal(t, 4096, impl.alignmentBytes)
	assert.Empty(t, impl.sections)
}

func TestBuilder_SetArchitecture(t *testing.T) {
	logger := testLogger(t)
	b := NewBuilder(logger)

	tests := []struct {
		name    string
		arch    string
		wantErr bool
	}{
		{name: "x86_64", arch: "x86_64", wantErr: false},
		{name: "aarch64", arch: "aarch64", wantErr: false},
		{name: "arm", arch: "arm", wantErr: false},
		{name: "riscv64", arch: "riscv64", wantErr: false},
		{name: "invalid", arch: "mips", wantErr: true},
		{name: "empty", arch: "", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := b.SetArchitecture(tt.arch)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "unsupported architecture")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestBuilder_AddSection(t *testing.T) {
	logger := testLogger(t)
	b := NewBuilder(logger)

	t.Run("valid section", func(t *testing.T) {
		err := b.AddSection(".test", []byte("test data"))
		require.NoError(t, err)
	})

	t.Run("name too long", func(t *testing.T) {
		err := b.AddSection(".toolongname", []byte("data"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "section name too long")
	})

	t.Run("max length name", func(t *testing.T) {
		err := b.AddSection("12345678", []byte("data"))
		require.NoError(t, err)
	})
}

func TestBuilder_Build_InvalidUKI(t *testing.T) {
	logger := testLogger(t)
	b := NewBuilder(logger)

	// Missing kernel
	uki := &UKI{
		Initramfs: strings.NewReader("initramfs"),
		Cmdline:   "root=/dev/sda1",
	}

	var buf strings.Builder
	err := b.Build(uki, &buf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid UKI configuration")
}

func TestObjcopyBuilder_SetArchitecture(t *testing.T) {
	logger := testLogger(t)
	b := NewObjcopyBuilder(logger)

	tests := []struct {
		name    string
		arch    string
		wantErr bool
	}{
		{name: "x86_64", arch: "x86_64", wantErr: false},
		{name: "aarch64", arch: "aarch64", wantErr: false},
		{name: "invalid", arch: "sparc", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := b.SetArchitecture(tt.arch)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestObjcopyBuilder_AddSection(t *testing.T) {
	logger := testLogger(t)
	b := NewObjcopyBuilder(logger)

	t.Run("valid section", func(t *testing.T) {
		err := b.AddSection(".custom", []byte("custom data"))
		require.NoError(t, err)
	})

	t.Run("name too long", func(t *testing.T) {
		err := b.AddSection(".toolongname", []byte("data"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "section name too long")
	})
}

func TestObjcopyBuilder_Build_InvalidUKI(t *testing.T) {
	logger := testLogger(t)
	b := NewObjcopyBuilder(logger)

	uki := &UKI{
		Kernel:  strings.NewReader("kernel"),
		Cmdline: "root=/dev/sda1",
		// Missing initramfs
	}

	var buf strings.Builder
	err := b.Build(uki, &buf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid UKI configuration")
}

// testIOError is the cause a failingReader or failingWriter reports.
type testIOError struct{}

func (testIOError) Error() string { return "test i/o failure" }

var errTestRead = testIOError{}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errTestRead }

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errTestRead }

// stubPE returns an in-memory EFI stub with header room for ten more sections.
func stubPE() []byte {
	return authenticodetest.SectionedPE(1, 400)
}

// stubWithFreeSlots returns an EFI stub whose header has room for exactly n
// more section headers, filling the spare room with placeholder sections.
func stubWithFreeSlots(t *testing.T, n int) []byte {
	t.Helper()
	p, err := newPEPatcher(authenticodetest.SectionedPE(1, 0))
	require.NoError(t, err)
	free := func() int {
		tableEnd := p.sectionTableBase + uint32(p.numberOfSections)*sectionHeaderSize
		return (int(p.firstSectionRawData) - int(tableEnd)) / sectionHeaderSize
	}
	require.GreaterOrEqual(t, free(), n)
	for free() > n {
		require.NoError(t, p.addSection(".fill", []byte("F"), 0x40000040))
	}
	return p.bytes()
}

// fullUKI returns a UKI carrying every optional component.
func fullUKI() *UKI {
	return &UKI{
		Kernel:     strings.NewReader("KERNEL"),
		Initramfs:  strings.NewReader("INITRD"),
		Cmdline:    "root=/dev/sda1 ro",
		OSRelease:  "ID=test",
		Stub:       bytes.NewReader(stubPE()),
		Microcode:  strings.NewReader("UCODE"),
		Splash:     strings.NewReader("SPLASH"),
		DeviceTree: strings.NewReader("DTB"),
		SBAT:       "sbat,1",
	}
}

func readAllString(t *testing.T, r io.Reader) string {
	t.Helper()
	require.NotNil(t, r)
	data, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(bytes.TrimRight(data, "\x00"))
}

func TestBuilder_Build_RoundTripsThroughParser(t *testing.T) {
	logger := testLogger(t)
	b := NewBuilder(logger)
	require.NoError(t, b.AddSection(".custom", []byte("CUSTOM")))

	var out bytes.Buffer
	require.NoError(t, b.Build(fullUKI(), &out))

	parsed, err := NewParser(logger).Parse(bytes.NewReader(out.Bytes()))
	require.NoError(t, err)
	assert.Equal(t, "KERNEL", readAllString(t, parsed.Kernel))
	assert.Equal(t, "INITRD", readAllString(t, parsed.Initramfs))
	assert.Equal(t, "root=/dev/sda1 ro", parsed.Cmdline)
	assert.Equal(t, "ID=test", strings.TrimRight(parsed.OSRelease, "\x00"))
	assert.Equal(t, "UCODE", readAllString(t, parsed.Microcode))
	assert.Equal(t, "SPLASH", readAllString(t, parsed.Splash))
	assert.Equal(t, "DTB", readAllString(t, parsed.DeviceTree))
	assert.Equal(t, "sbat,1", strings.TrimRight(parsed.SBAT, "\x00"))

	names, err := NewParser(logger).ListSections(bytes.NewReader(out.Bytes()))
	require.NoError(t, err)
	// The stub's own section comes first, then the UKI sections in boot order,
	// then custom sections.
	assert.Equal(t,
		[]string{".osrel", ".cmdline", ".ucode", ".splash", ".linux", ".initrd", ".dtb", ".sbat", ".custom"},
		names[1:])

	custom, err := NewParser(logger).ExtractSection(bytes.NewReader(out.Bytes()), ".custom")
	require.NoError(t, err)
	assert.Equal(t, "CUSTOM", string(bytes.TrimRight(custom, "\x00")))
}

func TestBuilder_Build_Errors(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(u *UKI)
		output  io.Writer
		wantMsg string
		wantIO  bool
	}{
		{"invalid stub", func(u *UKI) { u.Stub = strings.NewReader("not a PE") }, nil, "failed to parse kernel as PE", false},
		{"stub read", func(u *UKI) { u.Stub = failingReader{} }, nil, "failed to load EFI stub", true},
		{"kernel read", func(u *UKI) { u.Kernel = failingReader{} }, nil, "failed to read kernel", true},
		{"initramfs read", func(u *UKI) { u.Initramfs = failingReader{} }, nil, "failed to read initramfs", true},
		{"microcode read", func(u *UKI) { u.Microcode = failingReader{} }, nil, "failed to read microcode", true},
		{"splash read", func(u *UKI) { u.Splash = failingReader{} }, nil, "failed to read splash", true},
		{"device tree read", func(u *UKI) { u.DeviceTree = failingReader{} }, nil, "failed to read device tree", true},
		{"no header space", func(u *UKI) { u.Stub = bytes.NewReader(stubWithFreeSlots(t, 0)) }, nil, "failed to add section .osrel", false},
		{"output write", func(u *UKI) {}, failingWriter{}, "failed to write UKI", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := fullUKI()
			tt.mutate(u)
			out := tt.output
			if out == nil {
				out = &bytes.Buffer{}
			}

			err := NewBuilder(testLogger(t)).Build(u, out)
			require.Error(t, err)
			var wrapped *WrappedError
			require.ErrorAs(t, err, &wrapped)
			assert.Contains(t, err.Error(), tt.wantMsg)
			assert.Equal(t, tt.wantIO, errors.Is(err, errTestRead))
		})
	}
}

func TestBuilder_Build_NoSpaceForCustomSection(t *testing.T) {
	b := NewBuilder(testLogger(t))
	require.NoError(t, b.AddSection(".custom", []byte("x")))
	u := &UKI{
		Kernel:    strings.NewReader("K"),
		Initramfs: strings.NewReader("I"),
		Cmdline:   "c",
		// Room for exactly the three required sections.
		Stub: bytes.NewReader(stubWithFreeSlots(t, 3)),
	}

	err := b.Build(u, &bytes.Buffer{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to add custom section .custom")
	var noSpace *ErrNoHeaderSpace
	assert.ErrorAs(t, err, &noSpace)
}

func TestBuilder_LoadStub_DefaultPathMissing(t *testing.T) {
	b := NewBuilder(testLogger(t)).(*builder)
	b.stubPath = filepath.Join(t.TempDir(), "missing.efi.stub")
	u := &UKI{Kernel: strings.NewReader("K"), Initramfs: strings.NewReader("I"), Cmdline: "c"}

	err := b.Build(u, &bytes.Buffer{})
	require.Error(t, err)
	var cmdErr *CommandOutputError
	require.ErrorAs(t, err, &cmdErr)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.Contains(t, err.Error(), "install systemd-efistub package")
}

func TestBuilder_LoadStub_DefaultPathUsed(t *testing.T) {
	b := NewBuilder(testLogger(t)).(*builder)
	b.stubPath = filepath.Join(t.TempDir(), "linux.efi.stub")
	require.NoError(t, os.WriteFile(b.stubPath, stubPE(), 0o600))
	u := &UKI{Kernel: strings.NewReader("K"), Initramfs: strings.NewReader("I"), Cmdline: "c"}

	var out bytes.Buffer
	require.NoError(t, b.Build(u, &out))
	names, err := NewParser(testLogger(t)).ListSections(&out)
	require.NoError(t, err)
	assert.Equal(t, []string{".cmdline", ".linux", ".initrd"}, names[1:])
}

func TestBuilder_BuildFile(t *testing.T) {
	logger := testLogger(t)
	path := filepath.Join(t.TempDir(), "uki.efi")

	require.NoError(t, NewBuilder(logger).BuildFile(fullUKI(), path))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
	parsed, err := NewParser(logger).ParseFile(path)
	require.NoError(t, err)
	assert.Equal(t, "root=/dev/sda1 ro", parsed.Cmdline)
}

func TestBuilder_BuildFile_Errors(t *testing.T) {
	logger := testLogger(t)

	t.Run("create fails", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing-dir", "uki.efi")
		err := NewBuilder(logger).BuildFile(fullUKI(), path)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to create output file")
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("build fails and removes the file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "uki.efi")
		u := fullUKI()
		u.Kernel = failingReader{}
		err := NewBuilder(logger).BuildFile(u, path)
		require.ErrorIs(t, err, errTestRead)
		_, statErr := os.Stat(path)
		assert.ErrorIs(t, statErr, os.ErrNotExist)
	})
}
