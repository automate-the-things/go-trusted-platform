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

package config

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// accessACLAttr is the extended attribute that holds the POSIX access ACL of
// a file.
const accessACLAttr = "system.posix_acl_access"

// readAccessACL returns the access ACL of an open file, nil when it has none
// or its file system has no ACLs.
func readAccessACL(f *os.File) ([]byte, error) {
	for {
		size, err := unix.Fgetxattr(int(f.Fd()), accessACLAttr, nil)
		if noAccessACL(err) {
			return nil, nil
		}
		if err != nil {
			return nil, &os.PathError{Op: "read ACL", Path: f.Name(), Err: err}
		}
		acl := make([]byte, size)
		n, err := unix.Fgetxattr(int(f.Fd()), accessACLAttr, acl)
		switch {
		case errors.Is(err, unix.ERANGE):
			// The ACL grew between the two calls.
			continue
		case noAccessACL(err):
			return nil, nil
		case err != nil:
			return nil, &os.PathError{Op: "read ACL", Path: f.Name(), Err: err}
		}
		return acl[:n], nil
	}
}

// writeAccessACL gives an open file the access ACL acl, or none when acl is
// nil. An ACL also sets the permission bits of the file.
func writeAccessACL(f *os.File, acl []byte) error {
	if acl != nil {
		if err := unix.Fsetxattr(int(f.Fd()), accessACLAttr, acl, 0); err != nil {
			return &os.PathError{Op: "set ACL", Path: f.Name(), Err: err}
		}
		return nil
	}
	if err := unix.Fremovexattr(int(f.Fd()), accessACLAttr); err != nil && !noAccessACL(err) {
		return &os.PathError{Op: "remove ACL", Path: f.Name(), Err: err}
	}
	return nil
}

// noAccessACL reports whether err says that a file has no access ACL, or its
// file system has no ACLs.
func noAccessACL(err error) bool {
	return errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP)
}
