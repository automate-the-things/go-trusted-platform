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

//go:build !nbd

package container

import (
	"io"
	"log/slog"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
)

// The twins of nbd.go for a binary built without the nbd tag (#2608). Such a
// binary holds no NBD export server: a manifest with a diskless-nbd node is
// refused at start-up with disklessroot.ErrNBDNotBuilt.

// newNBDServer refuses a manifest that has a diskless-nbd node.
func newNBDServer(_ *ServerConfig, manifest *Manifest, _ *slog.Logger) (exportServer, error) {
	for _, entry := range manifest.Nodes {
		if entry.BootModel == disklessroot.BootModelNBD {
			return nil, ErrServerStartFailed{Cause: disklessroot.ErrNBDNotBuilt}
		}
	}
	return nil, nil
}

// openExportFile has no export to open.
func openExportFile(*ServerConfig, string, string) (io.ReadCloser, int64, error) {
	return nil, 0, disklessroot.ErrNBDNotBuilt
}

// isNotInstalled is false: without NBD no export is ever read.
func isNotInstalled(error) bool { return false }

// nbdServerArg has no export server to name.
func nbdServerArg(*ServerConfig) (string, error) {
	return "", disklessroot.ErrNBDNotBuilt
}
