package vtpm

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/require"
)

// failingWriter rejects every write.
type failingWriter struct{}

var errWriteRejected = errors.New("write rejected")

func (failingWriter) Write([]byte) (int, error) { return 0, errWriteRejected }

func TestCoverage964_ExportErrors(t *testing.T) {
	ctx := context.Background()
	cfg := createTestConfig(t)
	archiver := NewArchiver(cfg, logging.DefaultLogger())
	writeBundleManifest(t, cfg, "export-964")

	err := archiver.Export(ctx, "export-964", failingWriter{})
	require.Equal(t, ErrArchiveOperationFailed{Operation: "export", Cause: errWriteRejected}, err)

	// tar has no representation for a unix socket, so the walk must stop.
	listener, err := net.Listen("unix", filepath.Join(cfg.BundlePath("export-964"), "tpm", "s.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
	err = archiver.Export(ctx, "export-964", &bytes.Buffer{})
	var archiveErr ErrArchiveOperationFailed
	require.ErrorAs(t, err, &archiveErr)
	require.Equal(t, "export", archiveErr.Operation)
}

// tarEntry is one member of a test archive.
type tarEntry struct {
	name     string
	typeflag byte
	body     string
}

// buildArchive returns the gzip-compressed tar of entries, with the raw tar
// stream cut to cut bytes when cut is positive.
func buildArchive(t *testing.T, entries []tarEntry, cut int) []byte {
	t.Helper()

	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Typeflag: entry.typeflag, Mode: 0600, Size: int64(len(entry.body))}
		if entry.typeflag == tar.TypeDir {
			header.Mode = 0700
			header.Size = 0
		}
		require.NoError(t, tw.WriteHeader(header))
		_, err := tw.Write([]byte(entry.body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())

	stream := raw.Bytes()
	if cut > 0 {
		stream = stream[:cut]
	}
	var compressed bytes.Buffer
	gzw := gzip.NewWriter(&compressed)
	_, err := gzw.Write(stream)
	require.NoError(t, err)
	require.NoError(t, gzw.Close())
	return compressed.Bytes()
}

func manifestEntry(id string) tarEntry {
	return tarEntry{name: "p/manifest.json", typeflag: tar.TypeReg, body: `{"version":"1.0","id":"` + id + `"}`}
}

func TestCoverage964_ImportFromFileRejectsBrokenArchives(t *testing.T) {
	block := string(bytes.Repeat([]byte("x"), 1024))
	tests := []struct {
		name    string
		id      string
		entries []tarEntry
		cut     int
	}{
		{"junk instead of tar", "junk", nil, 0},
		{"manifest cut short", "short", []tarEntry{manifestEntry("short")}, 520},
		{"member body cut short", "body", []tarEntry{manifestEntry("body"), {name: "p/tpm/state", typeflag: tar.TypeReg, body: block}}, 1024 + 512 + 100},
		{"member header cut short", "header", []tarEntry{manifestEntry("header"), {name: "p/tpm/state", typeflag: tar.TypeReg, body: "s"}}, 2048 + 100},
		{"directory under a file", "dirfile", []tarEntry{manifestEntry("dirfile"), {name: "p/f", typeflag: tar.TypeReg, body: "f"}, {name: "p/f/sub", typeflag: tar.TypeDir}}, 0},
		{"file under a file", "filefile", []tarEntry{manifestEntry("filefile"), {name: "p/g", typeflag: tar.TypeReg, body: "g"}, {name: "p/g/x", typeflag: tar.TypeReg, body: "x"}}, 0},
		{"file over a directory", "filedir", []tarEntry{manifestEntry("filedir"), {name: "p/d", typeflag: tar.TypeDir}, {name: "p/d", typeflag: tar.TypeReg, body: "d"}}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := createTestConfig(t)
			archiver := NewArchiver(cfg, logging.DefaultLogger())
			data := buildJunkArchive(t)
			if tt.entries != nil {
				data = buildArchive(t, tt.entries, tt.cut)
			}
			path := filepath.Join(t.TempDir(), "bundle.tar.gz")
			require.NoError(t, os.WriteFile(path, data, 0600))

			bundle, err := archiver.ImportFromFile(context.Background(), path)

			require.Nil(t, bundle)
			var archiveErr ErrArchiveOperationFailed
			require.ErrorAs(t, err, &archiveErr)
			require.Equal(t, "import", archiveErr.Operation)
			require.NoDirExists(t, cfg.BundlePath(tt.id), "a failed import leaves no partial bundle")
		})
	}
}

// buildJunkArchive returns a valid gzip stream whose content is no tar.
func buildJunkArchive(t *testing.T) []byte {
	t.Helper()

	var compressed bytes.Buffer
	gzw := gzip.NewWriter(&compressed)
	_, err := gzw.Write(bytes.Repeat([]byte{0x7f}, 1024))
	require.NoError(t, err)
	require.NoError(t, gzw.Close())
	return compressed.Bytes()
}

func TestCoverage964_ImportFromFileSkipsForeignMembers(t *testing.T) {
	cfg := createTestConfig(t)
	archiver := NewArchiver(cfg, logging.DefaultLogger())
	data := buildArchive(t, []tarEntry{
		manifestEntry("skip-964"),
		{name: "p/", typeflag: tar.TypeDir},
		{name: "other/x", typeflag: tar.TypeReg, body: "foreign"},
		{name: "p/../../escape", typeflag: tar.TypeReg, body: "escape"},
		{name: "p/tpm/state", typeflag: tar.TypeReg, body: "state"},
	}, 0)
	path := filepath.Join(t.TempDir(), "bundle.tar.gz")
	require.NoError(t, os.WriteFile(path, data, 0600))

	bundle, err := archiver.ImportFromFile(context.Background(), path)

	require.NoError(t, err)
	require.Equal(t, "skip-964", bundle.ID)
	bundlePath := cfg.BundlePath("skip-964")
	state, err := os.ReadFile(filepath.Join(bundlePath, "tpm", "state"))
	require.NoError(t, err)
	require.Equal(t, "state", string(state))
	require.NoFileExists(t, filepath.Join(bundlePath, "x"))
	require.NoFileExists(t, filepath.Join(filepath.Dir(bundlePath), "escape"))
	require.NoFileExists(t, filepath.Join(filepath.Dir(filepath.Dir(bundlePath)), "escape"))
}

func TestCoverage964_ImportAndValidateRejectBrokenArchives(t *testing.T) {
	tests := []struct {
		name string
		data func(t *testing.T) []byte
	}{
		{"junk instead of tar", buildJunkArchive},
		{"manifest cut short", func(t *testing.T) []byte { return buildArchive(t, []tarEntry{manifestEntry("short")}, 520) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			archiver := NewArchiver(createTestConfig(t), logging.DefaultLogger())

			_, err := archiver.Import(context.Background(), bytes.NewReader(tt.data(t)))
			var archiveErr ErrArchiveOperationFailed
			require.ErrorAs(t, err, &archiveErr)
			require.Equal(t, "import", archiveErr.Operation)

			_, err = archiver.ValidateArchive(context.Background(), bytes.NewReader(tt.data(t)))
			require.Error(t, err)
		})
	}
}

func TestCoverage964_ImportRejectsUnusableBundleID(t *testing.T) {
	cfg := createTestConfig(t)
	archiver := NewArchiver(cfg, logging.DefaultLogger())
	data := buildArchive(t, []tarEntry{manifestEntry(`bad\u0000id`)}, 0)

	_, err := archiver.Import(context.Background(), bytes.NewReader(data))

	var archiveErr ErrArchiveOperationFailed
	require.ErrorAs(t, err, &archiveErr)
	require.Equal(t, "import", archiveErr.Operation)
}
