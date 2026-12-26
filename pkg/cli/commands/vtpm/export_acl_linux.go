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
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// accessACLAttr is the extended attribute that holds the POSIX access ACL of
// a file.
const accessACLAttr = "system.posix_acl_access"

// copyAccessACL gives the file at to the access ACL of the file at from, or
// none when from has none. A filesystem without ACLs is not an error.
func copyAccessACL(from, to string) error {
	acl, err := readAccessACL(from)
	if err != nil {
		return &os.PathError{Op: "read ACL", Path: from, Err: err}
	}
	if acl != nil {
		if err := unix.Lsetxattr(to, accessACLAttr, acl, 0); err != nil {
			return &os.PathError{Op: "set ACL", Path: to, Err: err}
		}
		return nil
	}
	if err := unix.Lremovexattr(to, accessACLAttr); err != nil && !noAccessACL(err) {
		return &os.PathError{Op: "remove ACL", Path: to, Err: err}
	}
	return nil
}

// readAccessACL returns the access ACL of the file at path, nil when it has
// none.
func readAccessACL(path string) ([]byte, error) {
	for {
		size, err := unix.Lgetxattr(path, accessACLAttr, nil)
		if noAccessACL(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		acl := make([]byte, size)
		n, err := unix.Lgetxattr(path, accessACLAttr, acl)
		switch {
		case errors.Is(err, unix.ERANGE):
			// The ACL grew between the two calls.
			continue
		case noAccessACL(err):
			return nil, nil
		case err != nil:
			return nil, err
		}
		return acl[:n], nil
	}
}

// noAccessACL reports whether err says that a file has no access ACL, or its
// filesystem has no ACLs.
func noAccessACL(err error) bool {
	return errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP)
}
