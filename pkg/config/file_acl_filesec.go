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
	"encoding/binary"
	"errors"
)

// macOS passes the ACL of a file in a kauth_filesec: a magic number, a user and
// a group that are left zero here, the count of the entries, the flags and the
// entries. An ACL in this package is the part from the count on.
const (
	filesecMagic      = 0x012cc16d
	filesecNoACL      = 0xffffffff // the count of a file without an ACL
	filesecACLOffset  = 4 + 16 + 16
	filesecEntries    = 8 // the offset of the entries in an ACL
	filesecEntrySize  = 24
	filesecMaxEntries = 128
	// attrReferenceSize is the size of the offset and the length that come
	// before an attribute of variable length.
	attrReferenceSize = 8
	// attrReplySize holds a reply with the longest ACL.
	attrReplySize = 4 + attrReferenceSize + filesecACLOffset + filesecEntries + filesecMaxEntries*filesecEntrySize
)

var errFilesecReply = errors.New("the reply of the system is not that of an access control list")

// aclOfReply returns the ACL in what getattrlist wrote to a buffer when asked
// for the extended security of a file, nil when the file has none. A reply it
// does not understand is an error, never a file without an ACL.
func aclOfReply(reply []byte) ([]byte, error) {
	order := binary.NativeEndian
	if len(reply) < 4+attrReferenceSize {
		return nil, errFilesecReply
	}
	size := uint64(order.Uint32(reply))
	if size < 4+attrReferenceSize || size > uint64(len(reply)) {
		return nil, errFilesecReply
	}
	// The offset counts from the reference itself.
	reference := reply[4:size]
	offset, length := uint64(order.Uint32(reference)), uint64(order.Uint32(reference[4:]))
	if length == 0 {
		return nil, nil
	}
	if offset < attrReferenceSize || offset+length > uint64(len(reference)) || length < filesecACLOffset+filesecEntries {
		return nil, errFilesecReply
	}
	filesec := reference[offset : offset+length]
	if order.Uint32(filesec) != filesecMagic {
		return nil, errFilesecReply
	}
	acl := filesec[filesecACLOffset:]
	count := uint64(order.Uint32(acl))
	if count == filesecNoACL {
		return nil, nil
	}
	if end := filesecEntries + count*filesecEntrySize; end <= uint64(len(acl)) {
		return acl[:end], nil
	}
	return nil, errFilesecReply
}

// aclRequest is the buffer that makes setattrlist give a file the ACL, or none
// when acl is nil.
func aclRequest(acl []byte) []byte {
	order := binary.NativeEndian
	if acl == nil {
		acl = order.AppendUint32(nil, filesecNoACL)
		acl = order.AppendUint32(acl, 0)
	}
	request := order.AppendUint32(nil, attrReferenceSize)
	request = order.AppendUint32(request, uint32(filesecACLOffset+len(acl)))
	request = order.AppendUint32(request, filesecMagic)
	request = append(request, make([]byte, filesecACLOffset-4)...)
	return append(request, acl...)
}
