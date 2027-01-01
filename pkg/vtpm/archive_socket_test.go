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

package vtpm

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// listenInBundle opens a unix socket called name in the TPM state directory
// of the bundle id.
func listenInBundle(t *testing.T, cfg *Config, id, name string) {
	t.Helper()
	listener, err := net.Listen("unix", filepath.Join(cfg.BundlePath(id), "tpm", name))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
}

func TestArchiver_Export_RunningBundleKeepsTPMState(t *testing.T) {
	const id = "running"
	ctx := context.Background()
	source := &Config{BaseDir: shortSocketDir(t)}
	writeBundleManifest(t, source, id)
	state := []byte("tpm-state")
	require.NoError(t, os.WriteFile(filepath.Join(source.BundlePath(id), "tpm", "tpm2-00.permall"), state, 0o600))
	listenInBundle(t, source, id, "swtpm.sock")

	var archive bytes.Buffer
	require.NoError(t, NewArchiver(source, logging.DefaultLogger()).Export(ctx, id, &archive))

	target := &Config{BaseDir: t.TempDir()}
	_, err := NewArchiver(target, logging.DefaultLogger()).Import(ctx, &archive)
	require.NoError(t, err)
	restored, err := os.ReadFile(filepath.Join(target.BundlePath(id), "tpm", "tpm2-00.permall"))
	require.NoError(t, err)
	require.Equal(t, state, restored)
	_, err = os.Lstat(filepath.Join(target.BundlePath(id), "tpm", "swtpm.sock"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestArchiver_Export_FailedExportIsNotACompleteArchive(t *testing.T) {
	const id = "partial"
	cfg := &Config{BaseDir: shortSocketDir(t)}
	writeBundleManifest(t, cfg, id)
	listenInBundle(t, cfg, id, "other.sock")

	var archive bytes.Buffer
	require.Error(t, NewArchiver(cfg, logging.DefaultLogger()).Export(context.Background(), id, &archive))

	reader, err := gzip.NewReader(&archive)
	require.NoError(t, err)
	_, err = io.ReadAll(reader)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

var errFlushRejected = errors.New("flush rejected")

// firstWriteOnly accepts one write, which is the gzip header, and rejects the
// writes that follow it.
type firstWriteOnly struct{ used bool }

func (w *firstWriteOnly) Write(p []byte) (int, error) {
	if w.used {
		return 0, errFlushRejected
	}
	w.used = true
	return len(p), nil
}

func TestArchiver_Export_ReportsAFailedFinalWrite(t *testing.T) {
	const id = "flush"
	cfg := &Config{BaseDir: t.TempDir()}
	writeBundleManifest(t, cfg, id)

	err := NewArchiver(cfg, logging.DefaultLogger()).Export(context.Background(), id, &firstWriteOnly{})
	require.Equal(t, ErrArchiveOperationFailed{Operation: "export", Cause: errFlushRejected}, err)
}
