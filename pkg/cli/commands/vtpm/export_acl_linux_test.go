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
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// aclNaming returns the extended attribute value of an ACL that lets the
// owner read and write, and the owning group and the named user read.
func aclNaming(uid uint32) []byte {
	const noID = 0xffffffff
	acl := binary.LittleEndian.AppendUint32(nil, 2) // the format's version
	for _, e := range []struct {
		tag, perm uint16
		id        uint32
	}{
		{tag: 0x01, perm: 6, id: noID}, // the owner
		{tag: 0x02, perm: 4, id: uid},  // a named user
		{tag: 0x04, perm: 4, id: noID}, // the owning group
		{tag: 0x10, perm: 4, id: noID}, // the mask
		{tag: 0x20, perm: 0, id: noID}, // everyone else
	} {
		acl = binary.LittleEndian.AppendUint16(acl, e.tag)
		acl = binary.LittleEndian.AppendUint16(acl, e.perm)
		acl = binary.LittleEndian.AppendUint32(acl, e.id)
	}
	return acl
}

// TestRunExport_OverwriteKeepsTheACL shows that an archive written with
// --overwrite has the access ACL of the file it replaces, and none of the
// users the default ACL of the directory names.
func TestRunExport_OverwriteKeepsTheACL(t *testing.T) {
	for name, existing := range map[string][]byte{
		"file without an ACL": nil,
		"file with an ACL":    aclNaming(54321),
	} {
		t.Run(name, func(t *testing.T) {
			sock := startVTPMServer(t, &fakeVTPMServer{chunks: [][]byte{[]byte("new")}})
			dir := t.TempDir()
			output := filepath.Join(dir, "out.tar.gz")
			require.NoError(t, os.WriteFile(output, []byte("old-archive"), 0o600))
			require.NoError(t, os.Chmod(output, 0o640))
			before, err := os.Stat(output)
			require.NoError(t, err)
			err = unix.Setxattr(dir, "system.posix_acl_default", aclNaming(12345), 0)
			if errors.Is(err, unix.ENOTSUP) {
				t.Skip("the filesystem has no ACLs")
			}
			require.NoError(t, err)
			if existing != nil {
				require.NoError(t, unix.Setxattr(output, accessACLAttr, existing, 0))
			}

			_, err = captureStdout(t, func() error {
				return runExport(socketFlags(sock, cli.OutputFormatTable), "b-1", output, true)
			})

			require.NoError(t, err)
			acl, err := readAccessACL(output)
			require.NoError(t, err)
			assert.Equal(t, existing, acl)
			after, err := os.Stat(output)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o640), after.Mode().Perm())
			assert.False(t, os.SameFile(before, after), "the old file was written in place")
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, "new", string(data))
			requireOnlyEntry(t, dir, "out.tar.gz")
		})
	}
}

// TestCopyAccessACL_Refused shows that an ACL that cannot be read or set is an
// error, and not taken for a file without one.
func TestCopyAccessACL_Refused(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	missing := filepath.Join(dir, "missing")

	require.ErrorIs(t, copyAccessACL(missing, file), os.ErrNotExist)
	require.ErrorIs(t, copyAccessACL(file, missing), os.ErrNotExist)
}
