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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// filesecACL is an ACL with the given number of entries.
func filesecACL(entries int) []byte {
	acl := binary.NativeEndian.AppendUint32(nil, uint32(entries))
	acl = binary.NativeEndian.AppendUint32(acl, 0)
	for n := range entries * filesecEntrySize {
		acl = append(acl, byte(n))
	}
	return acl
}

// attrReply is what getattrlist writes for an attribute of variable length: the
// size of the whole, then what setattrlist takes.
func attrReply(request []byte) []byte {
	return append(binary.NativeEndian.AppendUint32(nil, uint32(4+len(request))), request...)
}

// The ACL that a file is given is the one that is read from it.
func TestACLOfReply_ReadsWhatIsSet(t *testing.T) {
	for name, acl := range map[string][]byte{
		"none":              nil,
		"no entries":        filesecACL(0),
		"one entry":         filesecACL(1),
		"most entries":      filesecACL(filesecMaxEntries),
		"with other values": append(binary.NativeEndian.AppendUint32(nil, 1), make([]byte, 4+filesecEntrySize)...),
	} {
		t.Run(name, func(t *testing.T) {
			reply := attrReply(aclRequest(acl))
			require.LessOrEqual(t, len(reply), attrReplySize)
			// The rest of the buffer is not part of the reply.
			got, err := aclOfReply(append(reply, make([]byte, 16)...))
			require.NoError(t, err)
			assert.Equal(t, acl, got)
		})
	}
}

// The system leaves the attribute empty for a file without an ACL.
func TestACLOfReply_EmptyAttribute(t *testing.T) {
	reply := binary.NativeEndian.AppendUint32(nil, 12)
	reply = binary.NativeEndian.AppendUint32(reply, attrReferenceSize)
	reply = binary.NativeEndian.AppendUint32(reply, 0)
	acl, err := aclOfReply(reply)
	require.NoError(t, err)
	assert.Nil(t, acl)
}

// A reply that is not understood does not show that there is no ACL.
func TestACLOfReply_RefusesAnotherReply(t *testing.T) {
	change := func(at int, to uint32) []byte {
		reply := attrReply(aclRequest(filesecACL(2)))
		binary.NativeEndian.PutUint32(reply[at:], to)
		return reply
	}
	const filesec = 4 + attrReferenceSize
	for name, reply := range map[string][]byte{
		"nothing":                    nil,
		"zeros":                      make([]byte, attrReplySize),
		"size above the buffer":      change(0, 1<<20),
		"offset into the reference":  change(4, 4),
		"offset behind the end":      change(4, 1<<20),
		"length behind the end":      change(8, 1<<20),
		"length below the smallest":  change(8, 20),
		"another magic number":       change(filesec, 1),
		"more entries than returned": change(filesec+filesecACLOffset, 3),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := aclOfReply(reply)
			require.ErrorIs(t, err, errFilesecReply)
		})
	}
}
