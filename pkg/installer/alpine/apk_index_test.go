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

package alpine

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of this file check how the package index is read.

// TestAPKManager_parseAPKINDEX_TarReadError tests tar reading errors
func TestAPKManager_parseAPKINDEX_TarReadError(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tmpDir := t.TempDir()
	m := NewAPKManager("https://example.com", "3.20", "x86_64", tmpDir, logger)

	// Create a tar.gz with invalid tar content
	indexPath := filepath.Join(tmpDir, "corrupt.tar.gz")
	f, err := os.Create(indexPath)
	if err != nil {
		t.Fatalf("failed to create file: %v", err)
	}

	gzw := gzip.NewWriter(f)
	// Write some data that looks like gzip but isn't valid tar
	_, _ = gzw.Write([]byte("this is not valid tar data but is gzipped"))
	_ = gzw.Close()
	_ = f.Close()

	_, err = m.parseAPKINDEX(indexPath, "test-package")
	if err == nil {
		t.Error("expected error for corrupted tar")
	}
}

// TestAPKManager_parseAPKINDEXContent_ScannerError tests scanner errors
func TestAPKManager_parseAPKINDEXContent_ScannerError(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewAPKManager("https://example.com", "3.20", "x86_64", "/tmp", logger)

	// Create a reader that returns an error
	errReader := &errorReader{err: errors.New("read error")}
	_, err := m.parseAPKINDEXContent(errReader, "test")
	if err == nil {
		t.Error("expected error from scanner")
	}
}

// errorReader is a reader that always returns an error
type errorReader struct {
	err error
}

func (r *errorReader) Read(p []byte) (n int, err error) {
	return 0, r.err
}

// TestAPKManager_getPackageInfo_ParseError tests APKINDEX parsing errors
func TestAPKManager_getPackageInfo_ParseError(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tmpDir := t.TempDir()

	// Create invalid APKINDEX
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		gzw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gzw)

		// Create APKINDEX with no content
		hdr := &tar.Header{
			Name:     "APKINDEX",
			Mode:     0644,
			Size:     0,
			Typeflag: tar.TypeReg,
		}
		_ = tw.WriteHeader(hdr)
		_ = tw.Close()
		_ = gzw.Close()

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
	}))
	defer server.Close()

	m := NewAPKManager(server.URL, "3.20", "x86_64", tmpDir, logger)
	_, err := m.getPackageInfo(context.Background(), "test-pkg")
	if err == nil {
		t.Error("expected error for empty APKINDEX")
	}
}

// TestAPKManager_parseAPKINDEXContent_ComplexPackageEntry tests complex parsing
func TestAPKManager_parseAPKINDEXContent_ComplexPackageEntry(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewAPKManager("https://example.com", "3.20", "x86_64", "/tmp", logger)

	// Test with all possible fields
	content := `P:bash
V:5.2.21-r0
A:x86_64
S:123456
I:654321
T:The GNU Bourne Again Shell
U:https://www.gnu.org/software/bash/
L:GPL-3.0-or-later
o:bash
m:Maintainer <maintainer@example.com>
t:1700000000
c:commit123
D:so:libc.musl-x86_64.so.1
p:cmd:bash cmd:sh
C:Q1abc123def456
X:unknown-field-should-be-ignored

P:second-package
V:2.0.0
A:x86_64
C:Q2xyz

`
	reader := strings.NewReader(content)
	pkgInfo, err := m.parseAPKINDEXContent(reader, "bash")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if pkgInfo.Name != "bash" {
		t.Errorf("expected name bash, got %s", pkgInfo.Name)
	}
	if pkgInfo.Version != "5.2.21-r0" {
		t.Errorf("expected version 5.2.21-r0, got %s", pkgInfo.Version)
	}
	if pkgInfo.Architecture != "x86_64" {
		t.Errorf("expected arch x86_64, got %s", pkgInfo.Architecture)
	}
	if pkgInfo.Checksum != "Q1abc123def456" {
		t.Errorf("expected checksum Q1abc123def456, got %s", pkgInfo.Checksum)
	}
}
