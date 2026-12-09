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

package nbd

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
)

// TestBootModelNBD_MatchesNBDPackage holds the boot model that code built
// without NBD names (disklessroot.BootModelNBD) to the one the export server
// reads from the kernel command line, and both to the bootstrap.yaml value.
func TestBootModelNBD_MatchesNBDPackage(t *testing.T) {
	if BootModel != disklessroot.BootModelNBD {
		t.Fatalf("nbd.BootModel = %q, disklessroot.BootModelNBD = %q", BootModel, disklessroot.BootModelNBD)
	}
	if disklessroot.BootModelNBD != "diskless-nbd" {
		t.Fatalf("disklessroot.BootModelNBD = %q, want the bootstrap.yaml value diskless-nbd", disklessroot.BootModelNBD)
	}
	cmdline := disklessroot.ParamBootModel + "=" + disklessroot.BootModelNBD + " " + ParamServer + "=192.0.2.1:10809"
	if _, ok, err := ServerFromCmdline(cmdline); err != nil || !ok {
		t.Fatalf("ServerFromCmdline(%q) = %v, %v; want the NBD server read", cmdline, ok, err)
	}
}
