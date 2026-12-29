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
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// requireOnlyEntry fails unless name is the only entry of dir.
func requireOnlyEntry(t *testing.T, dir, name string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	require.Equal(t, []string{name}, names)
}

// openSinkAt opens the sink for output as runExport does.
func openSinkAt(output string, overwrite bool) (*exportSink, error) {
	target, err := findExportTarget(output, overwrite)
	if err != nil {
		return nil, err
	}
	return openExportSink(target, overwrite)
}

// TestRunExport_OverwriteReplacesOnlyOnSuccess shows that a refused export
// with --overwrite keeps the archive already at the destination, and that a
// successful one replaces it; neither leaves a temporary file.
func TestRunExport_OverwriteReplacesOnlyOnSuccess(t *testing.T) {
	for name, tc := range map[string]struct {
		fail bool
		want string
	}{
		"refused export keeps the archive":       {fail: true, want: "old-archive"},
		"successful export replaces the archive": {want: "new"},
	} {
		t.Run(name, func(t *testing.T) {
			sock := startVTPMServer(t, &fakeVTPMServer{fail: tc.fail, chunks: [][]byte{[]byte("new")}})
			dir := t.TempDir()
			output := filepath.Join(dir, "out.tar.gz")
			require.NoError(t, os.WriteFile(output, []byte("old-archive"), 0o600))

			_, err := captureStdout(t, func() error {
				return runExport(socketFlags(sock, cli.OutputFormatTable), "b-1", output, true)
			})

			if tc.fail {
				var exportErr ErrExportBundleFailed
				require.ErrorAs(t, err, &exportErr)
				assert.Contains(t, exportErr.Reason, backendFailure)
			} else {
				require.NoError(t, err)
			}
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(data))
			info, err := os.Stat(output)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			requireOnlyEntry(t, dir, "out.tar.gz")
		})
	}
}

// TestRunExport_OverwriteKeepsTheMode shows that an archive written with
// --overwrite has the permission bits of the file it replaces, and that a new
// one is readable by its owner only.
func TestRunExport_OverwriteKeepsTheMode(t *testing.T) {
	for name, tc := range map[string]struct {
		existing os.FileMode // 0: no file there
		want     os.FileMode
	}{
		"group-readable file": {existing: 0o640, want: 0o640},
		"world-readable file": {existing: 0o644, want: 0o644},
		"no file":             {want: 0o600},
	} {
		t.Run(name, func(t *testing.T) {
			sock := startVTPMServer(t, &fakeVTPMServer{chunks: [][]byte{[]byte("new")}})
			dir := t.TempDir()
			output := filepath.Join(dir, "out.tar.gz")
			if tc.existing != 0 {
				require.NoError(t, os.WriteFile(output, []byte("old-archive"), 0o600))
				// Chmod, unlike WriteFile, is not subject to the umask.
				require.NoError(t, os.Chmod(output, tc.existing))
			}

			_, err := captureStdout(t, func() error {
				return runExport(socketFlags(sock, cli.OutputFormatTable), "b-1", output, true)
			})

			require.NoError(t, err)
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, "new", string(data))
			info, err := os.Stat(output)
			require.NoError(t, err)
			assert.Equal(t, tc.want, info.Mode().Perm())
			requireOnlyEntry(t, dir, "out.tar.gz")
		})
	}
}

// TestExportSink_OverwriteKeepsTheOwner shows that a replaced archive is given
// the owner and group of the old file while only its owner can read it, and
// that the old file itself is written where that is not permitted.
func TestExportSink_OverwriteKeepsTheOwner(t *testing.T) {
	for name, refused := range map[string]bool{"owner set": false, "owner refused": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "out.tar.gz")
			require.NoError(t, os.WriteFile(output, []byte("old-archive"), 0o600))
			require.NoError(t, os.Chmod(output, 0o640))
			before, err := os.Stat(output)
			require.NoError(t, err)
			owner, ok := before.Sys().(*syscall.Stat_t)
			require.True(t, ok)
			sink, err := openSinkAt(output, true)
			require.NoError(t, err)
			calls := 0
			sink.chown = func(name string, uid, gid int) error {
				calls++
				assert.Equal(t, int(owner.Uid), uid)
				assert.Equal(t, int(owner.Gid), gid)
				info, err := os.Stat(name)
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "opened before the owner was set")
				if refused {
					return &os.PathError{Op: "chown", Path: name, Err: syscall.EPERM}
				}
				return os.Chown(name, uid, gid)
			}
			_, err = sink.file.WriteString("new")
			require.NoError(t, err)

			size, err := sink.commit()

			require.NoError(t, err)
			assert.Equal(t, int64(3), size)
			assert.Equal(t, 1, calls)
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, "new", string(data))
			after, err := os.Stat(output)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o640), after.Mode().Perm())
			assert.Equal(t, refused, os.SameFile(before, after), "the old file is written only when the owner is refused")
			requireOnlyEntry(t, dir, "out.tar.gz")
		})
	}
}

// TestExportSink_RefusedACLWritesInPlace shows that the old file itself is
// written, and so keeps its ACL, where the ACL cannot be copied, and that the
// new archive is still closed to others at that point.
func TestExportSink_RefusedACLWritesInPlace(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "out.tar.gz")
	require.NoError(t, os.WriteFile(output, []byte("old-archive"), 0o600))
	require.NoError(t, os.Chmod(output, 0o640))
	before, err := os.Stat(output)
	require.NoError(t, err)
	sink, err := openSinkAt(output, true)
	require.NoError(t, err)
	calls := 0
	sink.copyACL = func(from, to string) error {
		calls++
		assert.Equal(t, sink.dest, from)
		assert.Equal(t, sink.file.Name(), to)
		info, err := os.Stat(to)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "opened before the ACL was set")
		return &os.PathError{Op: "set ACL", Path: to, Err: syscall.EPERM}
	}
	_, err = sink.file.WriteString("new")
	require.NoError(t, err)

	size, err := sink.commit()

	require.NoError(t, err)
	assert.Equal(t, int64(3), size)
	assert.Equal(t, 1, calls)
	data, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.Equal(t, "new", string(data))
	after, err := os.Stat(output)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), after.Mode().Perm())
	assert.True(t, os.SameFile(before, after), "the old file was replaced")
	requireOnlyEntry(t, dir, "out.tar.gz")
}

// TestExportSink_UnreadableArchiveKeepsTheOldOne shows that the old archive
// keeps its bytes when it has to be written in place and the new archive
// cannot be opened for reading.
func TestExportSink_UnreadableArchiveKeepsTheOldOne(t *testing.T) {
	for name, tc := range map[string]struct {
		spoil     func(name string) error
		rootReads bool // root opens the spoiled file all the same
	}{
		"mode without read": {
			spoil:     func(name string) error { return os.Chmod(name, 0o200) },
			rootReads: true,
		},
		"name removed": {spoil: os.Remove},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.rootReads && os.Geteuid() == 0 {
				t.Skip("root ignores the mode; the removed name covers it")
			}
			dir := t.TempDir()
			output := filepath.Join(dir, "out.tar.gz")
			require.NoError(t, os.WriteFile(output, []byte("old-archive"), 0o600))
			sink, err := openSinkAt(output, true)
			require.NoError(t, err)
			sink.chown = func(name string, _, _ int) error {
				require.NoError(t, tc.spoil(name))
				return &os.PathError{Op: "chown", Path: name, Err: syscall.EPERM}
			}
			_, err = sink.file.WriteString("new")
			require.NoError(t, err)

			_, err = sink.commit()

			require.Error(t, err)
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, "old-archive", string(data))
			requireOnlyEntry(t, dir, "out.tar.gz")
		})
	}
}

// TestExportSink_UnreadableArchiveCreatesNoFile shows that nothing is left at
// a new destination when the archive has to be copied and cannot be opened.
func TestExportSink_UnreadableArchiveCreatesNoFile(t *testing.T) {
	dir := t.TempDir()
	sink, err := openSinkAt(filepath.Join(dir, "out.tar.gz"), false)
	require.NoError(t, err)
	sink.link = func(oldname, newname string) error {
		require.NoError(t, os.Remove(oldname))
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: syscall.EPERM}
	}

	_, err = sink.commit()

	require.ErrorIs(t, err, os.ErrNotExist)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestRunExport_KeepsAFileCreatedDuringTheTransfer shows that an export
// without --overwrite refuses to replace a file that appeared at the
// destination after the stream started, and that --overwrite replaces it.
func TestRunExport_KeepsAFileCreatedDuringTheTransfer(t *testing.T) {
	for name, tc := range map[string]struct {
		overwrite bool
		want      string
	}{
		"without --overwrite": {want: "other-archive"},
		"with --overwrite":    {overwrite: true, want: "new"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "out.tar.gz")
			sock := startVTPMServer(t, &fakeVTPMServer{
				chunks:      [][]byte{[]byte("new")},
				afterChunks: func() error { return os.WriteFile(output, []byte("other-archive"), 0o600) },
			})

			_, err := captureStdout(t, func() error {
				return runExport(socketFlags(sock, cli.OutputFormatTable), "b-1", output, tc.overwrite)
			})

			if tc.overwrite {
				require.NoError(t, err)
			} else {
				var exists ErrOutputFileExists
				require.ErrorAs(t, err, &exists)
				assert.Equal(t, output, exists.Path)
			}
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(data))
			requireOnlyEntry(t, dir, "out.tar.gz")
		})
	}
}

// TestExportSink_WithoutHardLinks shows that a new archive is still published,
// and an existing file still kept, where the filesystem has no hard links.
func TestExportSink_WithoutHardLinks(t *testing.T) {
	for name, exists := range map[string]bool{"new file": false, "file created meanwhile": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "out.tar.gz")
			sink, err := openSinkAt(output, false)
			require.NoError(t, err)
			sink.link = func(oldname, newname string) error {
				return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: syscall.EPERM}
			}
			_, err = sink.file.WriteString("new")
			require.NoError(t, err)
			want := "new"
			if exists {
				want = "other-archive"
				require.NoError(t, os.WriteFile(output, []byte(want), 0o600))
			}

			size, err := sink.commit()

			if exists {
				var existsErr ErrOutputFileExists
				require.ErrorAs(t, err, &existsErr)
			} else {
				require.NoError(t, err)
				assert.Equal(t, int64(3), size)
			}
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, want, string(data))
			info, err := os.Stat(output)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			requireOnlyEntry(t, dir, "out.tar.gz")
		})
	}
}

// TestRunExport_FollowsASymlink shows that an export to a symbolic link
// replaces the file it names and keeps the link.
func TestRunExport_FollowsASymlink(t *testing.T) {
	sock := startVTPMServer(t, &fakeVTPMServer{chunks: [][]byte{[]byte("new")}})
	target := filepath.Join(t.TempDir(), "target.tar.gz")
	require.NoError(t, os.WriteFile(target, []byte("old-archive"), 0o600))
	link := filepath.Join(t.TempDir(), "link.tar.gz")
	require.NoError(t, os.Symlink(target, link))

	_, err := captureStdout(t, func() error {
		return runExport(socketFlags(sock, cli.OutputFormatTable), "b-1", link, true)
	})

	require.NoError(t, err)
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink, "the link was replaced")
	data, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "new", string(data))
}

// TestRunExport_CreatesTheTargetOfADanglingSymlink shows that an export to a
// symbolic link whose target does not exist creates the target and keeps the
// link, with and without --overwrite.
func TestRunExport_CreatesTheTargetOfADanglingSymlink(t *testing.T) {
	for name, tc := range map[string]struct {
		links     func(dir string) map[string]string // link name to its target
		overwrite bool
	}{
		"absolute target": {
			links: func(dir string) map[string]string {
				return map[string]string{"link": filepath.Join(dir, "data", "target")}
			},
		},
		"relative target": {
			links:     func(string) map[string]string { return map[string]string{"link": "data/target"} },
			overwrite: true,
		},
		"link to a link": {
			links: func(string) map[string]string {
				return map[string]string{"link": "data/next", "data/next": "target"}
			},
		},
		"parent of a linked directory": {
			links: func(string) map[string]string {
				return map[string]string{"link": "sub/../target", "sub": "data/inner"}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			sock := startVTPMServer(t, &fakeVTPMServer{chunks: [][]byte{[]byte("new")}})
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "data", "inner"), 0o700))
			for link, target := range tc.links(dir) {
				require.NoError(t, os.Symlink(target, filepath.Join(dir, link)))
			}
			link := filepath.Join(dir, "link")

			_, err := captureStdout(t, func() error {
				return runExport(socketFlags(sock, cli.OutputFormatTable), "b-1", link, tc.overwrite)
			})

			require.NoError(t, err)
			info, err := os.Lstat(link)
			require.NoError(t, err)
			assert.NotZero(t, info.Mode()&os.ModeSymlink, "the link was replaced")
			data, err := os.ReadFile(filepath.Join(dir, "data", "target"))
			require.NoError(t, err)
			assert.Equal(t, "new", string(data))
		})
	}
}

// TestExportSink_DoesNotFollowALaterSymlink shows that a symbolic link created
// at the output path after the export looked at it is not followed: it stays
// without --overwrite, is replaced with it, and what it names is untouched.
func TestExportSink_DoesNotFollowALaterSymlink(t *testing.T) {
	for name, tc := range map[string]struct {
		overwrite  bool
		linkTarget bool // whether what the link names exists
	}{
		"dangling link":                    {},
		"link to a file":                   {linkTarget: true},
		"dangling link, with --overwrite":  {overwrite: true},
		"link to a file, with --overwrite": {overwrite: true, linkTarget: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "out.tar.gz")
			victim := filepath.Join(t.TempDir(), "victim")
			if tc.linkTarget {
				require.NoError(t, os.WriteFile(victim, []byte("victim"), 0o600))
			}
			target, err := findExportTarget(output, tc.overwrite)
			require.NoError(t, err)
			require.NoError(t, os.Symlink(victim, output))
			sink, err := openExportSink(target, tc.overwrite)
			require.NoError(t, err)
			_, err = sink.file.WriteString("new")
			require.NoError(t, err)

			_, err = sink.commit()

			info, statErr := os.Lstat(output)
			require.NoError(t, statErr)
			if tc.overwrite {
				require.NoError(t, err)
				assert.True(t, info.Mode().IsRegular(), "the link was not replaced")
			} else {
				var exists ErrOutputFileExists
				require.ErrorAs(t, err, &exists)
				assert.NotZero(t, info.Mode()&os.ModeSymlink, "the link was replaced")
			}
			if tc.linkTarget {
				data, err := os.ReadFile(victim)
				require.NoError(t, err)
				assert.Equal(t, "victim", string(data))
			} else {
				_, err := os.Lstat(victim)
				assert.ErrorIs(t, err, os.ErrNotExist, "the target of the link was created")
			}
			requireOnlyEntry(t, dir, "out.tar.gz")
		})
	}
}

// TestRunExport_WritesAPipeDirectly shows that a destination that is not a
// regular file is written directly and stays after a refused export.
func TestRunExport_WritesAPipeDirectly(t *testing.T) {
	for name, fail := range map[string]bool{"refused export": true, "successful export": false} {
		t.Run(name, func(t *testing.T) {
			sock := startVTPMServer(t, &fakeVTPMServer{fail: fail, chunks: [][]byte{[]byte("new")}})
			dir := t.TempDir()
			pipe := filepath.Join(dir, "pipe")
			require.NoError(t, syscall.Mkfifo(pipe, 0o600))
			// Opened read-write, the reader neither blocks nor sees EOF.
			reader, err := os.OpenFile(pipe, os.O_RDWR, 0)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, reader.Close()) })

			_, err = captureStdout(t, func() error {
				return runExport(socketFlags(sock, cli.OutputFormatTable), "b-1", pipe, true)
			})

			if fail {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				got := make([]byte, 3)
				_, err = io.ReadFull(reader, got)
				require.NoError(t, err)
				assert.Equal(t, "new", string(got))
			}
			info, err := os.Lstat(pipe)
			require.NoError(t, err)
			assert.NotZero(t, info.Mode()&os.ModeNamedPipe, "the pipe was replaced")
			requireOnlyEntry(t, dir, "pipe")
		})
	}
}
