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

package iso

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// A link in a reused staging tree gives way to the new file; the file it names,
// which may stand outside the tree, keeps its content.
func TestStagedFiles_ReplaceALinkAndNotTheFileItNames(t *testing.T) {
	const minirootfs = "alpine-minirootfs-3.22.2-x86_64.tar.gz"
	writers := map[string]struct {
		file  string
		write func(t *testing.T, dir string) error
	}{
		"platform package": {"p.apk", func(t *testing.T, dir string) error {
			src := filepath.Join(t.TempDir(), "new.apk")
			require.NoError(t, os.WriteFile(src, []byte("new"), 0o600))
			return copyLocalPackage(context.Background(), src, filepath.Join(dir, "p.apk"), takeAnyPackage)
		}},
		"minirootfs": {minirootfs, func(t *testing.T, dir string) error {
			return NewPreFetchBuilder(&PreFetchConfig{Mirror: cuttingMirror(t, 0, "new").URL, Version: "3.22", FullVersion: "3.22.2",
				Architecture: "x86_64", WorkDir: t.TempDir(), ISODir: dir}, logging.DefaultLogger()).fetchMinirootfs(context.Background())
		}},
		"initramfs": {"initramfs-lts", func(t *testing.T, dir string) error {
			fakeArchiveTools(t, "echo new")
			return repackInitramfs(context.Background(), t.TempDir(), filepath.Join(dir, "initramfs-lts"))
		}},
	}
	for name, w := range writers {
		for _, dangling := range []bool{false, true} {
			t.Run(name+map[bool]string{false: " over a link to a file", true: " over a dangling link"}[dangling], func(t *testing.T) {
				dir, outside := t.TempDir(), t.TempDir()
				target := filepath.Join(outside, "target")
				if !dangling {
					require.NoError(t, os.WriteFile(target, []byte("not the build's"), 0o600))
				}
				path := filepath.Join(dir, w.file)
				require.NoError(t, os.Symlink(target, path))

				require.NoError(t, w.write(t, dir))

				info, err := os.Lstat(path)
				require.NoError(t, err)
				assert.True(t, info.Mode().IsRegular(), "the link gives way to the file")
				got, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Contains(t, string(got), "new")
				assert.Equal(t, []string{w.file}, dirEntries(t, dir))
				if dangling {
					assert.Empty(t, dirEntries(t, outside))
					return
				}
				requireFile(t, target, "not the build's")
				requireMode(t, target, 0o600)
			})
		}
	}
}

// takeAnyPackage is the check of a copy whose content does not matter.
func takeAnyPackage(*os.File) error { return nil }

// fakeArchiveTools puts a find that runs findScript, and a cpio and a zstd that
// pass on what they read, in the place of the host's.
func fakeArchiveTools(t *testing.T, findScript string) {
	t.Helper()
	tools := t.TempDir()
	const pass = "while read -r line; do echo \"$line\"; done"
	for name, script := range map[string]string{"find": findScript, "cpio": pass, "zstd": pass} {
		require.NoError(t, os.WriteFile(filepath.Join(tools, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755))
	}
	t.Setenv("PATH", tools)
}

// An ISO copy is the operator's own path: a link there keeps pointing at the
// file it names, which gets the copy. One that names no file is refused.
func TestCopyISO_ThroughALink(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	src, link, target := filepath.Join(dir, "src.iso"), filepath.Join(dir, "link.iso"), filepath.Join(elsewhere, "real.iso")
	require.NoError(t, os.WriteFile(src, []byte("iso"), 0o640))
	require.NoError(t, os.Symlink(target, link))

	require.Error(t, CopyISO(context.Background(), src, link), "a dangling link")
	assert.Empty(t, dirEntries(t, elsewhere))

	require.NoError(t, os.WriteFile(target, []byte("earlier iso"), 0o600))
	require.NoError(t, CopyISO(context.Background(), src, link))
	requireFile(t, target, "iso")
	assert.Equal(t, []string{"real.iso"}, dirEntries(t, elsewhere))
	got, err := os.Readlink(link)
	require.NoError(t, err)
	assert.Equal(t, target, got)
}

// Only a regular file counts as a package an earlier build fetched. Anything
// else of that name would be left out of the index, so it ends the build.
func TestDownloadPackage_TakesOnlyARegularFileFromTheCache(t *testing.T) {
	const file = "busybox-1.0-r0.apk"
	pkg := &apkPackageEntry{Name: "busybox", Version: "1.0-r0"}
	elsewhere := filepath.Join(t.TempDir(), "other.apk")
	require.NoError(t, os.WriteFile(elsewhere, []byte("other package"), 0o644))

	for name, tc := range map[string]struct {
		place   func(path string) error
		refused bool
	}{
		"regular file": {func(path string) error { return os.WriteFile(path, []byte("cached"), 0o644) }, false},
		"directory":    {func(path string) error { return os.Mkdir(path, 0o755) }, true},
		"link":         {func(path string) error { return os.Symlink(elsewhere, path) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int64
			mirror := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
			t.Cleanup(mirror.Close)
			dir := t.TempDir()
			require.NoError(t, tc.place(filepath.Join(dir, file)))
			b := NewPreFetchBuilder(&PreFetchConfig{Mirror: mirror.URL, Version: "3.22", Architecture: "x86_64", WorkDir: t.TempDir()}, logging.DefaultLogger())

			err := b.downloadPackage(context.Background(), pkg, dir)

			assert.Zero(t, requests.Load(), "nothing is fetched")
			assert.Equal(t, []string{file}, dirEntries(t, dir))
			if !tc.refused {
				require.NoError(t, err)
				requireFile(t, filepath.Join(dir, file), "cached")
				return
			}
			var refused *MessageError
			require.ErrorAs(t, err, &refused)
			assert.Contains(t, err.Error(), file)
		})
	}
}

// A build that is cancelled while the last bytes go out does not replace the
// earlier file, whichever writer it is in.
func TestStagedFiles_CancelledAfterTheWriteKeepTheEarlierFile(t *testing.T) {
	writers := map[string]func(t *testing.T, ctx context.Context, dir string) error{
		"copied ISO": func(t *testing.T, ctx context.Context, dir string) error {
			src := filepath.Join(t.TempDir(), "src.iso")
			require.NoError(t, os.WriteFile(src, []byte("new"), 0o600))
			return CopyISO(ctx, src, filepath.Join(dir, "file"))
		},
		"initramfs": func(t *testing.T, ctx context.Context, dir string) error {
			fakeArchiveTools(t, "echo new")
			return repackInitramfs(ctx, t.TempDir(), filepath.Join(dir, "file"))
		},
		"platform package": func(t *testing.T, ctx context.Context, dir string) error {
			src := filepath.Join(t.TempDir(), "new.apk")
			require.NoError(t, os.WriteFile(src, []byte("new"), 0o600))
			return copyLocalPackage(ctx, src, filepath.Join(dir, "file"), takeAnyPackage)
		},
	}
	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "file")
			require.NoError(t, os.WriteFile(path, []byte("earlier"), 0o644))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			orig := closeOutput
			t.Cleanup(func() { closeOutput = orig })
			closeOutput = func(f *os.File) error {
				cancel()
				return orig(f)
			}

			require.ErrorIs(t, write(t, ctx, dir), context.Canceled)

			requireFile(t, path, "earlier")
			assert.Equal(t, []string{"file"}, dirEntries(t, dir))
		})
	}
}

// Cancelling the build ends the archive tools. The find here announces itself
// through one pipe and then waits on another that nobody writes to, so the
// repack returns only when the tool is stopped.
func TestRepackInitramfs_CancelStopsTheTools(t *testing.T) {
	dir, pipes := t.TempDir(), t.TempDir()
	output := filepath.Join(dir, "initramfs-lts")
	require.NoError(t, os.WriteFile(output, []byte("earlier initramfs"), 0o644))
	running, never := filepath.Join(pipes, "running"), filepath.Join(pipes, "never")
	require.NoError(t, syscall.Mkfifo(running, 0o600))
	require.NoError(t, syscall.Mkfifo(never, 0o600))
	fakeArchiveTools(t, "echo new; echo up > '"+running+"'; read -r line < '"+never+"'")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Returns when the tool has started.
		_, err := os.ReadFile(running)
		assert.NoError(t, err)
		cancel()
	}()

	require.ErrorIs(t, repackInitramfs(ctx, t.TempDir(), output), context.Canceled)

	requireFile(t, output, "earlier initramfs")
	assert.Equal(t, []string{"initramfs-lts"}, dirEntries(t, dir))
}

// The marker tells the build that the offline repository is complete, so a
// marker that cannot be stored ends the pre-fetch and leaves the earlier one.
func TestBuildLocalRepository_MarkerThatCannotBeStored(t *testing.T) {
	isoDir := t.TempDir()
	marker := filepath.Join(isoDir, ".pre-fetch")
	require.NoError(t, os.WriteFile(marker, []byte("earlier marker"), 0o644))
	b := newPlatformBuilder(t, platformMirror(t).URL, "", isoDir)
	b.config.ExtraPackages = []string{"p11-kit-server"}
	orig := closeOutput
	t.Cleanup(func() { closeOutput = orig })
	closeOutput = func(f *os.File) error {
		if strings.HasPrefix(filepath.Base(f.Name()), "..pre-fetch.") {
			return errors.Join(orig(f), errOutput)
		}
		return orig(f)
	}

	err := b.BuildLocalRepository(context.Background())

	var failed *ErrPreFetchFailed
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, "write_marker", failed.Operation)
	require.ErrorIs(t, err, errOutput)
	requireFile(t, marker, "earlier marker")
	for _, name := range dirEntries(t, isoDir) {
		assert.NotContains(t, name, ".tmp-", "no temporary file stays behind")
	}
}

// A killed build leaves its temporary file in the tree, and a retry in the same
// tree must not ship it: xorriso is told to leave out the names writeWholeFile
// gives those files, and no name of a finished file.
func TestBuildISO_LeavesOutTemporaryFiles(t *testing.T) {
	tmpDir := createTestISODirectory(t)
	isoDir, outputISO := filepath.Join(tmpDir, "iso"), filepath.Join(tmpDir, "test.iso")
	builder := fakeXorrisoBuilder(outputISO, nil, nil)
	runner, ok := builder.runner.(*mockXorrisoRunner)
	require.True(t, ok)
	require.NoError(t, builder.BuildISO(context.Background(), &ISOConfig{ISODir: isoDir, OutputISO: outputISO, VolumeID: "TEST_ISO"}))

	args := runner.capturedArgs
	at := slices.Index(args, "-m")
	require.NotEqual(t, -1, at, "xorriso gets a pattern to leave out")
	require.Less(t, at+1, len(args)-1, "the pattern stands before the tree")
	pattern := args[at+1]
	assert.Equal(t, isoDir, args[len(args)-1])

	finished := []string{"busybox-1.0-r0.apk", "initramfs-lts", ".pre-fetch", "APKINDEX.tar.gz", "alpine-minirootfs-3.22.2-x86_64.tar.gz"}
	for _, name := range finished {
		var temporary string
		require.NoError(t, writeWholeFile(context.Background(), filepath.Join(t.TempDir(), name), 0o644, func(out *os.File) error {
			temporary = filepath.Base(out.Name())
			return nil
		}))
		left, err := filepath.Match(pattern, temporary)
		require.NoError(t, err)
		assert.True(t, left, "%s is left out", temporary)
		packed, err := filepath.Match(pattern, name)
		require.NoError(t, err)
		assert.False(t, packed, "%s is packed", name)
	}
}

// watchSyncs calls seen with the path of each file or folder that is about to
// go to the disk, and lets the sync report what seen returns.
func watchSyncs(t *testing.T, seen func(path string) error) {
	t.Helper()
	orig := syncOutput
	t.Cleanup(func() { syncOutput = orig })
	syncOutput = func(f *os.File) error { return errors.Join(orig(f), seen(f.Name())) }
}

// publishers are the two ways a file takes its name: whole files, and the ISO
// download, which keeps its temporary file for a resume.
func publishers(t *testing.T) map[string]func(dir string) error {
	t.Helper()
	return map[string]func(dir string) error{
		"whole file": func(dir string) error {
			return writeWholeFile(context.Background(), filepath.Join(dir, "test.iso"), 0o644, func(out *os.File) error {
				_, err := out.WriteString("new")
				return err
			})
		},
		"ISO download": func(dir string) error {
			return downloadFile(context.Background(), &ISOConfig{Version: "3.22.2", ISO: "test.iso", URL: cuttingMirror(t, 0, "new").URL, WorkDir: dir})
		},
	}
}

// The content is on the disk before the file takes its name, and the folder
// after it, so a power cut leaves the earlier file or the whole new one.
func TestPublishedFiles_ReachTheDiskInOrder(t *testing.T) {
	for name, publish := range publishers(t) {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "test.iso")
			require.NoError(t, os.WriteFile(path, []byte("earlier"), 0o644))
			var steps []string
			watchSyncs(t, func(synced string) error {
				got, err := os.ReadFile(path)
				require.NoError(t, err)
				if synced == dir {
					steps = append(steps, "folder, name holds "+string(got))
					return nil
				}
				content, err := os.ReadFile(synced)
				require.NoError(t, err)
				steps = append(steps, string(content)+", name holds "+string(got))
				return nil
			})

			require.NoError(t, publish(dir))

			assert.Equal(t, []string{"new, name holds earlier", "folder, name holds new"}, steps)
		})
	}
}

// Content the disk does not take is not published. A folder the disk does not
// take is an error too, with the new file at its name.
func TestPublishedFiles_ReportASyncThatFails(t *testing.T) {
	for name, publish := range publishers(t) {
		t.Run(name+", content", func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "test.iso")
			require.NoError(t, os.WriteFile(path, []byte("earlier"), 0o644))
			watchSyncs(t, func(string) error { return errOutput })

			require.ErrorIs(t, publish(dir), errOutput)

			requireFile(t, path, "earlier")
		})
		t.Run(name+", folder", func(t *testing.T) {
			dir := t.TempDir()
			watchSyncs(t, func(synced string) error {
				if synced == dir {
					return errOutput
				}
				return nil
			})

			err := publish(dir)
			require.ErrorIs(t, err, errOutput)
			assert.NotErrorIs(t, err, os.ErrNotExist, "no temporary file is looked for")

			requireFile(t, filepath.Join(dir, "test.iso"), "new")
			assert.Equal(t, []string{"test.iso"}, dirEntries(t, dir))
		})
	}
	t.Run("no temporary file stays behind", func(t *testing.T) {
		dir := t.TempDir()
		watchSyncs(t, func(string) error { return errOutput })
		require.ErrorIs(t, publishers(t)["whole file"](dir), errOutput)
		assert.Empty(t, dirEntries(t, dir))
	})
}
