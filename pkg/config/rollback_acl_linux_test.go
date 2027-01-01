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
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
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

// setTestACL sets an ACL of a file or directory. A file system without ACLs
// fails the test, as it would show nothing there.
func setTestACL(t *testing.T, path, attr string, acl []byte) {
	t.Helper()
	err := unix.Setxattr(path, attr, acl, 0)
	if errors.Is(err, unix.ENOTSUP) {
		t.Fatalf("the file system of %s has no POSIX ACLs; set TMPDIR to a directory on one that has", path)
	}
	require.NoError(t, err)
}

// fileACL returns the access ACL of the file at path.
func fileACL(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	acl, err := readAccessACL(f)
	require.NoError(t, err)
	return acl
}

// The restored file has the access ACL of the file it replaces, and none when
// that file has none, also in a directory whose default ACL names a user. The
// copy set aside is private.
func TestRollbackTo_KeepsTheACL(t *testing.T) {
	for name, acl := range map[string][]byte{
		"file without an ACL": nil,
		"file with an ACL":    aclNaming(54321),
	} {
		t.Run(name, func(t *testing.T) {
			path, store, snap := rollbackAfterReload(t)
			require.NoError(t, os.Chmod(path, 0o640))
			setTestACL(t, filepath.Dir(path), "system.posix_acl_default", aclNaming(12345))
			if acl != nil {
				setTestACL(t, path, accessACLAttr, acl)
			}

			_, err := RollbackTo(store, snap.ID, "tester", nil)
			require.NoError(t, err)
			requireFile(t, path, "a: 1\n")
			assert.Equal(t, acl, fileACL(t, path))
			info, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())

			copies, err := filepath.Glob(path + ".rolled-back-*")
			require.NoError(t, err)
			require.Len(t, copies, 1)
			assert.Nil(t, fileACL(t, copies[0]))
			info, err = os.Stat(copies[0])
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		})
	}
}

// When the ACL cannot be read or given to a new file, the old file stays and is
// written over. When the copy could be open to others than its owner, there is
// none, and so no rollback.
func TestRollbackTo_KeepsTheFileWhenItsACLCannotBeGiven(t *testing.T) {
	for name, fail := range map[string]func(){
		"read": func() { readACL = func(*os.File) ([]byte, error) { return nil, os.ErrPermission } },
		"set": func() {
			readACL = func(*os.File) ([]byte, error) { return aclNaming(54321), nil }
			setACL = func(f *os.File, acl []byte) error {
				if acl != nil {
					return os.ErrPermission
				}
				return writeAccessACL(f, acl)
			}
		},
		"remove the inherited one": func() {
			setACL = func(*os.File, []byte) error { return os.ErrPermission }
		},
	} {
		t.Run(name, func(t *testing.T) {
			path, store, snap := rollbackAfterReload(t)
			restoreRead, restoreSet := readACL, setACL
			t.Cleanup(func() { readACL, setACL = restoreRead, restoreSet })
			fail()

			before, err := os.Stat(path)
			require.NoError(t, err)

			_, err = RollbackTo(store, snap.ID, "tester", nil)
			after, serr := os.Stat(path)
			require.NoError(t, serr)
			assert.True(t, os.SameFile(before, after))
			requireNoTemporaryFile(t, filepath.Dir(path))
			if name == "remove the inherited one" {
				require.ErrorIs(t, err, os.ErrPermission)
				requireFile(t, path, "a: 2\n")
				assert.Equal(t, 2, viper.GetInt("a"))
				return
			}
			require.NoError(t, err)
			requireWrittenOver(t, store, path, "a: 1\n", "a: 2\n")
		})
	}
}

// A file that is mounted at its path is told from one that is not.
func TestIsMountPoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	assert.False(t, isMountPoint(path))
	assert.False(t, onOtherDevice(path))
	assert.False(t, isMountPoint(path+"-missing"))
	assert.True(t, isMountPoint("/proc"))
	assert.True(t, onOtherDevice("/proc"))
}

// A file system without ACLs, or a file without one, is not an error; a file
// that cannot be asked is.
func TestReadAccessACL_NoACL(t *testing.T) {
	assert.True(t, noAccessACL(unix.ENOTSUP))
	assert.True(t, noAccessACL(unix.ENODATA))
	assert.False(t, noAccessACL(unix.EACCES))

	f, err := os.Create(filepath.Join(t.TempDir(), "file"))
	require.NoError(t, err)
	acl, err := readAccessACL(f)
	require.NoError(t, err)
	assert.Nil(t, acl)
	require.NoError(t, writeAccessACL(f, nil))
	require.Error(t, writeAccessACL(f, []byte("not an ACL")))
	require.NoError(t, f.Close())
	_, err = readAccessACL(f)
	require.Error(t, err)
	require.Error(t, writeAccessACL(f, nil))
}
