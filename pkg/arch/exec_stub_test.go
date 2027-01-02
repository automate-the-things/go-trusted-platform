// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package arch

import (
	"os"
	"syscall"
)

// writeExecutable is os.WriteFile for a program that a test runs. Tests in
// parallel start processes while this file is open for writing; a child forked
// at that moment holds the descriptor until its own exec, and running the
// program then fails with "text file busy". The read side of ForkLock keeps
// every fork of this process out until the file is closed.
func writeExecutable(path string, data []byte, mode os.FileMode) error {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(path, data, mode)
}
