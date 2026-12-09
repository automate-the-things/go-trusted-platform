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

//go:build nbd

package main

import (
	"flag"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/container"
)

// registerNBDFlags registers the NBD export server's flags and returns the
// function that reads them, after flag.Parse, into the container's config.
// The export server runs only when the manifest names a diskless-nbd node;
// these flags are ignored otherwise.
func registerNBDFlags() func() container.NBDConfig {
	nbdListen := flag.String("nbd-listen", "", "NBD-over-TLS listen address (default: dhcp-server-ip:10809)")
	nbdVolumeDir := flag.String("nbd-volume-dir", "", "directory holding one NBD root volume per diskless-nbd node (default: data-dir/nbd)")
	nbdStorageClass := flag.String("nbd-storage-class", "", "storage class whose provider holds the NBD root volumes (default: the volume config's default class, general: local files under nbd-volume-dir)")
	nbdVolumeSize := flag.Int64("nbd-volume-size", 0, "size in bytes of a new NBD root volume, a multiple of 512 (required for diskless-nbd nodes)")
	nbdCAFile := flag.String("nbd-ca-file", "", "platform CA bundle that verifies NBD client IDevIDs (required for diskless-nbd nodes)")
	nbdCert := flag.String("nbd-cert", "", "NBD server TLS certificate (required for diskless-nbd nodes)")
	nbdKey := flag.String("nbd-key", "", "NBD server TLS private key (required for diskless-nbd nodes)")
	return func() container.NBDConfig {
		return container.NBDConfig{
			ListenAddr:   *nbdListen,
			VolumeDir:    *nbdVolumeDir,
			StorageClass: *nbdStorageClass,
			VolumeSize:   *nbdVolumeSize,
			CAFile:       *nbdCAFile,
			CertFile:     *nbdCert,
			KeyFile:      *nbdKey,
		}
	}
}
