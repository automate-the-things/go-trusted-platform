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

func TestNewParser(t *testing.T) {
	logger := testLogger(t)
	p := NewParser(logger)
	require.NotNil(t, p)
}

func TestParser_Parse_InvalidPE(t *testing.T) {
	logger := testLogger(t)
	p := NewParser(logger)

	_, err := p.Parse(strings.NewReader("not a PE file"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid PE file")
}

func TestParser_Parse_EmptyReader(t *testing.T) {
	logger := testLogger(t)
	p := NewParser(logger)

	_, err := p.Parse(bytes.NewReader(nil))
	require.Error(t, err)
}

func TestParser_ParseFile_NotFound(t *testing.T) {
	logger := testLogger(t)
	p := NewParser(logger)

	_, err := p.ParseFile(filepath.Join(t.TempDir(), "nonexistent.efi"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to open file")
}

func TestParser_ExtractSection_InvalidPE(t *testing.T) {
	logger := testLogger(t)
	p := NewParser(logger)

	_, err := p.ExtractSection(strings.NewReader("not a PE"), ".cmdline")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid PE file")
}

func TestParser_ListSections_InvalidPE(t *testing.T) {
	logger := testLogger(t)
	p := NewParser(logger)

	_, err := p.ListSections(strings.NewReader("not a PE"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid PE file")
}

func TestTrimNullBytes(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "no nulls", input: ".text", expected: ".text"},
		{name: "trailing nulls", input: ".text\x00\x00\x00", expected: ".text"},
		{name: "empty", input: "", expected: ""},
		{name: "all nulls", input: "\x00\x00\x00", expected: ""},
		{name: "no trailing nulls", input: ".cmdline", expected: ".cmdline"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := trimNullBytes(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// buildWithSections assembles a PE carrying exactly the given sections.
func buildWithSections(t *testing.T, sections map[string]string) []byte {
	t.Helper()
	p, err := newPEPatcher(stubPE())
	require.NoError(t, err)
	for _, name := range []string{".linux", ".initrd", ".cmdline"} {
		if data, ok := sections[name]; ok {
			require.NoError(t, p.addSection(name, []byte(data), 0x40000040))
		}
	}
	return p.bytes()
}

func TestParser_Parse_MissingRequiredSections(t *testing.T) {
	tests := []struct {
		name     string
		sections map[string]string
		wantMsg  string
	}{
		{"no kernel", map[string]string{".initrd": "I", ".cmdline": "c"}, "UKI missing required .linux section"},
		{"no initramfs", map[string]string{".linux": "K", ".cmdline": "c"}, "UKI missing required .initrd section"},
		{"no cmdline", map[string]string{".linux": "K", ".initrd": "I"}, "UKI missing required .cmdline section"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewParser(testLogger(t)).Parse(bytes.NewReader(buildWithSections(t, tt.sections)))
			var msgErr *MessageError
			require.ErrorAs(t, err, &msgErr)
			assert.Equal(t, tt.wantMsg, msgErr.Msg)
		})
	}
}

// TestParser_InputErrors covers the shared read and PE-parse failures of
// every parser entry point.
func TestParser_InputErrors(t *testing.T) {
	p := NewParser(testLogger(t))
	entries := map[string]func(io.Reader) error{
		"Parse": func(r io.Reader) error { _, err := p.Parse(r); return err },
		"ExtractSection": func(r io.Reader) error {
			_, err := p.ExtractSection(r, ".linux")
			return err
		},
		"ListSections": func(r io.Reader) error { _, err := p.ListSections(r); return err },
	}
	for name, call := range entries {
		t.Run(name+"/read", func(t *testing.T) {
			err := call(failingReader{})
			require.ErrorIs(t, err, errTestRead)
			assert.Contains(t, err.Error(), "failed to read UKI")
		})
		t.Run(name+"/invalid PE", func(t *testing.T) {
			err := call(strings.NewReader("not a PE"))
			var wrapped *WrappedError
			require.ErrorAs(t, err, &wrapped)
			assert.Equal(t, "invalid PE file", wrapped.Msg)
		})
	}
}

func TestParser_ExtractSection_NotFound(t *testing.T) {
	data := buildWithSections(t, map[string]string{".linux": "K"})
	_, err := NewParser(testLogger(t)).ExtractSection(bytes.NewReader(data), ".initrd")
	var msgErr *MessageError
	require.ErrorAs(t, err, &msgErr)
	assert.Equal(t, "section not found: .initrd", msgErr.Msg)
}

func TestParser_ParseFile_Missing(t *testing.T) {
	_, err := NewParser(testLogger(t)).ParseFile(filepath.Join(t.TempDir(), "missing.efi"))
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Contains(t, err.Error(), "failed to open file")
}
