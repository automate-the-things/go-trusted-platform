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

//go:build !linux && !darwin

package config

import (
	"errors"
	"os"
)

// canExchange says that the system has no call that exchanges two files in one
// step, or none that is used here.
const canExchange = false

func exchangePaths(a, b string) error {
	return &os.LinkError{Op: "exchange", Old: a, New: b, Err: errors.ErrUnsupported}
}

// isMountPoint says whether a file is mounted at path itself, as far as its
// device tells.
func isMountPoint(path string) bool { return onOtherDevice(path) }

// findWriter: the system does not tell who has a file open.
func findWriter(*os.File) writerState { return writerUnknown }

// aclHoldsMode: no ACL is carried over here.
const aclHoldsMode = false

// readAccessACL cannot tell whether the file has an ACL: nothing here reads the
// ones that some of these systems have.
func readAccessACL(f *os.File) ([]byte, error) {
	return nil, &os.PathError{Op: "read ACL", Path: f.Name(), Err: errors.ErrUnsupported}
}

// writeAccessACL cannot give a file an ACL. Without one to give it does
// nothing, as the files of this package are then new ones of mode 0600 that
// take the place of no file with an ACL: see canExchange.
func writeAccessACL(f *os.File, acl []byte) error {
	if acl == nil {
		return nil
	}
	return &os.PathError{Op: "set ACL", Path: f.Name(), Err: errors.ErrUnsupported}
}
