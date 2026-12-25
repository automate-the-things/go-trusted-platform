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

package installer

import (
	"context"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
	"github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
)

// The twins of nbd_target.go and nbd_enrol.go for a binary built without the
// nbd tag (#2608). Such a binary holds no NBD code: a command line that
// selects a diskless-nbd root is refused with disklessroot.ErrNBDNotBuilt
// before any disk or TPM is touched, rather than installed some other way.

// nbdRootFromCmdline reports a command line that selects diskless-nbd as an
// NBD root this binary cannot serve. Any other command line, malformed or
// not, is left to the caller's own boot-model read. It reads the selector
// itself: disklessroot's reader refuses every model but diskless.
func nbdRootFromCmdline(liveCmdline string) (params []string, server string, isNBD bool, err error) {
	for _, field := range strings.Fields(liveCmdline) {
		if key, value, _ := strings.Cut(field, "="); key == disklessroot.ParamBootModel && value == disklessroot.BootModelNBD {
			return nil, "", true, disklessroot.ErrNBDNotBuilt
		}
	}
	return nil, "", false, nil
}

// enrollNBDIdentity refuses: checkBootModel already refused the install.
func (i *installer) enrollNBDIdentity(context.Context) error {
	return ErrEnrollment("refusing to attach the NBD export", disklessroot.ErrNBDNotBuilt)
}

// WithNBDOverlaySteps keeps the option's signature in a build without the
// nbd tag; such a build never runs the steps (attachNBDExport refuses).
func WithNBDOverlaySteps(steps initrd.NBDOverlaySteps) InstallerOption {
	return func(i *installer) { i.nbdOverlay = &steps }
}

// attachNBDExport refuses: a build without the nbd tag attaches no export,
// over the overlay or otherwise.
func (i *installer) attachNBDExport(context.Context) error {
	return ErrEnrollment("refusing to attach the NBD export", disklessroot.ErrNBDNotBuilt)
}

// useNBDTarget refuses: checkBootModel already refused the install.
func (i *installer) useNBDTarget() error {
	return ErrBootModel("refusing to install on the NBD export", disklessroot.ErrNBDNotBuilt)
}

// espFstabSource is the ESP's fstab source; without NBD the target is always
// a local disk, whose ESP carries the EFI label.
func espFstabSource(*DiskInfo) string {
	return "LABEL=EFI"
}
