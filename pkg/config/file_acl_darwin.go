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
	"bytes"
	"errors"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// canExchange says that the system has exchangePaths. The file system of the
// two files must offer it too.
const canExchange = true

// aclHoldsMode: the ACL and the permission bits of a file are set apart.
const aclHoldsMode = false

// exchangePaths exchanges the files at two paths in one step.
func exchangePaths(a, b string) error {
	if err := unix.RenamexNp(a, b, unix.RENAME_SWAP); err != nil {
		return &os.LinkError{Op: "exchange", Old: a, New: b, Err: err}
	}
	return nil
}

// isMountPoint says whether a file is mounted at path itself, as far as its
// device tells.
func isMountPoint(path string) bool { return onOtherDevice(path) }

// findWriter: the system does not tell who has a file open.
func findWriter(*os.File) writerState { return writerUnknown }

var errACLNotSet = errors.New("the file does not have the access control list it was given")

// readAccessACL returns the ACL of an open file, nil when the system says that
// it has none. Where the system does not say, it returns an error.
func readAccessACL(f *os.File) ([]byte, error) {
	reply := make([]byte, attrReplySize)
	if err := attributeCall(unix.SYS_FGETATTRLIST, f, reply, unix.FSOPT_REPORT_FULLSIZE); err != nil {
		return nil, &os.PathError{Op: "read ACL", Path: f.Name(), Err: err}
	}
	acl, err := aclOfReply(reply)
	if err != nil {
		return nil, &os.PathError{Op: "read ACL", Path: f.Name(), Err: err}
	}
	return acl, nil
}

// writeAccessACL gives an open file the ACL acl, or none when acl is nil, and
// reads it back: a file system can take the call and keep nothing.
func writeAccessACL(f *os.File, acl []byte) error {
	now, err := readAccessACL(f)
	if err != nil {
		return err
	}
	if (acl == nil) == (now == nil) && bytes.Equal(acl, now) {
		return nil
	}
	if err := attributeCall(unix.SYS_FSETATTRLIST, f, aclRequest(acl), 0); err != nil {
		return &os.PathError{Op: "set ACL", Path: f.Name(), Err: err}
	}
	if now, err = readAccessACL(f); err != nil {
		return err
	}
	if (acl == nil) != (now == nil) || !bytes.Equal(acl, now) {
		return &os.PathError{Op: "set ACL", Path: f.Name(), Err: errACLNotSet}
	}
	return nil
}

// attributeCall runs fgetattrlist or fsetattrlist for the extended security of
// an open file.
func attributeCall(call uintptr, f *os.File, buf []byte, options uintptr) error {
	list := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	_, _, errno := unix.Syscall6(call, f.Fd(), uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), options, 0)
	runtime.KeepAlive(f)
	if errno != 0 {
		return errno
	}
	return nil
}
