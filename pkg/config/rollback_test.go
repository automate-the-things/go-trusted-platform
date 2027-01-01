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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loadRollbackConfig writes content to a file called name in a new
// directory, reads it into a clean Viper and returns the file's path.
func loadRollbackConfig(t *testing.T, name, content string) string {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	viper.SetConfigFile(path)
	require.NoError(t, ReadConfigFile())
	return path
}

// replaceAndReload installs content at path and reloads it.
func replaceAndReload(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	_, err := ReloadFromDisk(nil)
	require.NoError(t, err)
}

func requireFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, want, string(got))
}

// A rollback writes what the file stated, in the file's own format: no
// default, override or environment value becomes a setting of the file.
func TestRollbackTo_RestoresTheFileContent(t *testing.T) {
	cases := []struct{ name, file, before, after string }{
		{"yaml", "config.yaml", "# the resolver\ndns:\n  ttl: 60\n", "dns:\n  ttl: 90\n"},
		{"json", "config.json", "{\"dns\": {\"ttl\": 60}}\n", "{\"dns\": {\"ttl\": 90}}\n"},
		{"toml", "config.toml", "# the resolver\n[dns]\nttl = 60\n", "[dns]\nttl = 90\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := loadRollbackConfig(t, tc.file, tc.before)
			viper.SetDefault("tenant-id", "default")
			viper.Set("debug", true)
			t.Setenv("ROLLBACK_PROBE", "from-the-environment")
			require.NoError(t, viper.BindEnv("probe.value", "ROLLBACK_PROBE"))

			store := newTestStore(t)
			snap, err := CaptureCurrent(store, "manual", "tester")
			require.NoError(t, err)
			replaceAndReload(t, path, tc.after)
			require.Equal(t, 90, viper.GetInt("dns.ttl"))

			undo, err := RollbackTo(store, snap.ID, "tester", nil)
			require.NoError(t, err)
			requireFile(t, path, tc.before)
			assert.Equal(t, 60, viper.GetInt("dns.ttl"))
			assert.True(t, viper.GetBool("debug"))

			// The rollback itself is undone the same way.
			_, err = RollbackTo(store, undo, "tester", nil)
			require.NoError(t, err)
			requireFile(t, path, tc.after)
			assert.Equal(t, 90, viper.GetInt("dns.ttl"))
		})
	}
}

// The snapshot a reload takes is taken after the new file was installed.
// Rolling back to it restores the content the replaced configuration was
// read from, not the new file.
func TestRollbackTo_PreReloadSnapshotUndoesTheReload(t *testing.T) {
	const before, after = "dns:\n  ttl: 60\n", "dns:\n  ttl: 90\n"
	path := loadRollbackConfig(t, "config.yaml", before)
	store := newTestStore(t)

	require.NoError(t, os.WriteFile(path, []byte(after), 0o600))
	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, nil, "tester")
	require.NoError(t, snapErr)
	require.NoError(t, err)
	require.Equal(t, 90, viper.GetInt("dns.ttl"))

	_, err = RollbackTo(store, id, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, before)
	assert.Equal(t, 60, viper.GetInt("dns.ttl"))
}

// A reload after a persisted update records the updated file.
func TestRollbackTo_PreReloadSnapshotAfterPersistedUpdate(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "dns:\n  ttl: 60\n")
	store := newTestStore(t)
	_, err := ApplySection(nil, "dns", map[string]string{"ttl": "75"}, true)
	require.NoError(t, err)
	persisted, err := os.ReadFile(path)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(path, []byte("dns:\n  ttl: 90\n"), 0o600))
	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, nil, "tester")
	require.NoError(t, snapErr)
	require.NoError(t, err)

	_, err = RollbackTo(store, id, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, string(persisted))
	assert.Equal(t, 75, viper.GetInt("dns.ttl"))
}

// Each of several reloads records the content of the one before it.
func TestRollbackTo_PreReloadSnapshotAfterAnotherReload(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
	store := newTestStore(t)
	replaceAndReload(t, path, "a: 2\n")
	require.NoError(t, os.WriteFile(path, []byte("a: 3\n"), 0o600))
	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, nil, "tester")
	require.NoError(t, snapErr)
	require.NoError(t, err)

	_, err = RollbackTo(store, id, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "a: 2\n")
}

// Without a record of what was loaded, a reload hands out no snapshot: the
// new file is not passed off as the old one. The reload itself still runs.
func TestReloadFromDiskWithSnapshot_NoSnapshotOfAnUnrecordedLoad(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
	other := filepath.Join(filepath.Dir(path), "other.yaml")
	require.NoError(t, os.WriteFile(other, []byte("a: 5\n"), 0o600))
	viper.SetConfigFile(other)
	store := newTestStore(t)
	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, nil, "tester")
	require.NoError(t, err)
	var invalid ErrInvalidSnapshotConfig
	require.ErrorAs(t, snapErr, &invalid)
	assert.Empty(t, id)
	all, err := store.List(0)
	require.NoError(t, err)
	assert.Empty(t, all)
	assert.Equal(t, 5, viper.GetInt("a"))
}

// A snapshot without the file's content is refused, and nothing changes.
func TestRollbackTo_RefusesSnapshotWithoutFileContent(t *testing.T) {
	for _, name := range []string{"config.yaml", "config.json", "config.toml"} {
		t.Run(name, func(t *testing.T) {
			content := map[string]string{
				"config.yaml": "a: 2\n", "config.json": "{\"a\": 2}\n", "config.toml": "a = 2\n",
			}[name]
			path := loadRollbackConfig(t, name, content)
			store := newTestStore(t)
			// The document an earlier version stored.
			doc, err := json.Marshal(map[string]any{
				"id": "old", "source_path": path, "tree": map[string]any{"a": 1},
			})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(store.pathFor("old"), doc, 0o600))

			_, err = RollbackTo(store, "old", "tester", nil)
			var refused ErrSnapshotWithoutFileContent
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, "old", refused.ID)
			assert.Contains(t, err.Error(), "does not record the content of the configuration file")
			requireFile(t, path, content)
			assert.Equal(t, 2, viper.GetInt("a"))
			all, err := store.List(0)
			require.NoError(t, err)
			assert.Len(t, all, 1, "a refused rollback takes no snapshot")
		})
	}
}

// The recorded content can state secrets, comments included, so a
// marshalled snapshot does not carry it; the store does.
func TestSnapshot_FileContentStaysInTheStore(t *testing.T) {
	const content = "# note-only-in-the-file\na: 1\n"
	loadRollbackConfig(t, "config.yaml", content)
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)

	got, err := store.Get(snap.ID)
	require.NoError(t, err)
	assert.Equal(t, content, string(got.FileContent))
	body, err := json.Marshal(got)
	require.NoError(t, err)
	var keys map[string]any
	require.NoError(t, json.Unmarshal(body, &keys))
	for _, k := range []string{"id", "created_at", "reason", "actor", "source_path", "tree"} {
		assert.Contains(t, keys, k)
	}
	assert.Len(t, keys, 6, "a marshalled snapshot holds only the fields it always had")

	info, err := os.Stat(store.pathFor(snap.ID))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// An empty configuration file is a recorded content, not a missing one.
func TestRollbackTo_EmptyFile(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "")
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	replaceAndReload(t, path, "a: 2\n")
	_, err = RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "")
}

// Without a backup of the current file there is no rollback. When no file can be
// made beside it, the backup is in the store.
func TestRollbackTo_StopsWhenTheBackupFails(t *testing.T) {
	longName := func(t *testing.T) (string, *FileSnapshotStore, *Snapshot) {
		// The file's name leaves no room for the backup's suffix.
		name := strings.Repeat("c", 245) + ".yaml"
		path := loadRollbackConfig(t, name, "a: 1\n")
		store := newTestStore(t)
		snap, err := CaptureCurrent(store, "manual", "tester")
		require.NoError(t, err)
		replaceAndReload(t, path, "a: 2\n")
		return path, store, snap
	}
	t.Run("write beside the file", func(t *testing.T) {
		path, store, snap := longName(t)
		_, err := RollbackTo(store, snap.ID, "tester", nil)
		require.NoError(t, err)
		requireWrittenOver(t, store, path, "a: 1\n", "a: 2\n")
		assert.Equal(t, 1, viper.GetInt("a"))
	})
	t.Run("write", func(t *testing.T) {
		path, store, snap := longName(t)
		// A store of another kind keeps no copy.
		_, err := RollbackTo(otherStore{store}, snap.ID, "tester", nil)
		require.NoError(t, err, "a shorter name has room beside the file")
		requireFile(t, path, "a: 1\n")
		mountedAloneIs(t, true)
		replaceAndReload(t, path, "a: 2\n")
		_, err = RollbackTo(otherStore{store}, snap.ID, "tester", nil)
		require.ErrorAs(t, err, new(ErrConfigFileNotReplaceable))
		requireFile(t, path, "a: 2\n")
		assert.Equal(t, 2, viper.GetInt("a"))
		entries, err := os.ReadDir(filepath.Dir(path))
		require.NoError(t, err)
		assert.Len(t, entries, 2, "a failed rollback leaves no other file than the copy of the first one")
	})
	t.Run("read", func(t *testing.T) {
		path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
		store := newTestStore(t)
		snap, err := CaptureCurrent(store, "manual", "tester")
		require.NoError(t, err)
		require.NoError(t, os.Remove(path))

		_, err = RollbackTo(store, snap.ID, "tester", nil)
		require.ErrorIs(t, err, os.ErrNotExist)
		_, err = os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

// A rollback puts a complete new file in place of the current one: a
// second name of the current file keeps its content.
func TestRollbackTo_ReplacesTheFileInOneStep(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	replaceAndReload(t, path, "a: 2\n")
	second := filepath.Join(t.TempDir(), "second-name.yaml")
	require.NoError(t, os.Link(path, second))

	_, err = RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "a: 1\n")
	requireFile(t, second, "a: 2\n")
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	require.Len(t, entries, 2, "the file and its backup")
	for _, e := range entries {
		if e.Name() != "config.yaml" {
			assert.Contains(t, e.Name(), "config.yaml.rolled-back-")
			requireFile(t, filepath.Join(filepath.Dir(path), e.Name()), "a: 2\n")
		}
	}
}

// A configuration path that is a symbolic link stays one.
func TestRollbackTo_KeepsASymbolicLink(t *testing.T) {
	path := loadRollbackConfig(t, "real.yaml", "a: 1\n")
	link := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.Symlink(path, link))
	viper.SetConfigFile(link)
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	replaceAndReload(t, path, "a: 2\n")

	_, err = RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink)
	requireFile(t, path, "a: 1\n")
}

// The restored file keeps the access of the file it replaces; the snapshot
// and the copy set aside stay private.
func TestRollbackTo_KeepsOwnerGroupAndPermissions(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	replaceAndReload(t, path, "a: 2\n")
	// Root can give the file to another account; any other user keeps it.
	if os.Geteuid() == 0 {
		require.NoError(t, os.Chown(path, 1234, 1235))
	}
	require.NoError(t, os.Chmod(path, 0o640))
	before, err := os.Stat(path)
	require.NoError(t, err)
	want := before.Sys().(*syscall.Stat_t)

	var uid, gid int
	restore := chownFile
	t.Cleanup(func() { chownFile = restore })
	chownFile = func(f *os.File, u, g int) error {
		uid, gid = u, g
		return restore(f, u, g)
	}
	_, err = RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "a: 1\n")
	assert.Equal(t, int(want.Uid), uid)
	assert.Equal(t, int(want.Gid), gid)
	after, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), after.Mode().Perm())
	got := after.Sys().(*syscall.Stat_t)
	assert.Equal(t, want.Uid, got.Uid)
	assert.Equal(t, want.Gid, got.Gid)

	backups, err := filepath.Glob(path + ".rolled-back-*")
	require.NoError(t, err)
	require.Len(t, backups, 1)
	for _, private := range []string{backups[0], store.pathFor(snap.ID)} {
		info, err := os.Stat(private)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

// Where two files cannot be exchanged in one step, the file is written over and
// its copy is in the store. It is the same file then, with the access it had.
func TestRollbackTo_WritesOverTheFileWithoutAnExchange(t *testing.T) {
	t.Run("the system has none", func(t *testing.T) {
		path, store, snap := rollbackAfterReload(t)
		restore := exchangeSupported
		t.Cleanup(func() { exchangeSupported = restore })
		exchangeSupported = false

		before, err := os.Stat(path)
		require.NoError(t, err)

		undo, err := RollbackTo(store, snap.ID, "tester", nil)
		require.NoError(t, err)
		requireWrittenOver(t, store, path, "a: 1\n", "a: 2\n")
		after, err := os.Stat(path)
		require.NoError(t, err)
		assert.True(t, os.SameFile(before, after))
		assert.Equal(t, before.Mode(), after.Mode())

		_, err = RollbackTo(store, undo, "tester", nil)
		require.NoError(t, err)
		requireFile(t, path, "a: 2\n")
	})
	for name, cause := range map[string]error{
		"the file system has none":  syscall.EINVAL,
		"the kernel has none":       syscall.ENOSYS,
		"the file is a mount point": syscall.EBUSY,
		"it is on another mount":    syscall.EXDEV,
	} {
		t.Run(name, func(t *testing.T) {
			path, store, snap := rollbackAfterReload(t)
			restore := exchangeFiles
			t.Cleanup(func() { exchangeFiles = restore })
			exchangeFiles = func(string, string) error { return cause }

			_, err := RollbackTo(store, snap.ID, "tester", nil)
			require.NoError(t, err)
			requireWrittenOver(t, store, path, "a: 1\n", "a: 2\n")
			assert.Equal(t, 1, viper.GetInt("a"))
		})
	}
}

// A file that goes away before it is replaced is not written anew; the copy of
// it stays.
func TestRollbackTo_StopsWhenTheFileGoesAway(t *testing.T) {
	r := newRace(t)
	r.when(beforeRename, func() { require.NoError(t, os.Remove(r.path)) })
	_, err := RollbackTo(r.store, r.snap, "tester", nil)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Lstat(r.path)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Equal(t, []string{"a: 2\n"}, r.copies())
}

// When a new file cannot have the owner of the old one, the old one stays and is
// written over.
func TestRollbackTo_KeepsTheFileWhenItsOwnerCannotBeGiven(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	replaceAndReload(t, path, "a: 2\n")
	restore := chownFile
	t.Cleanup(func() { chownFile = restore })
	chownFile = func(*os.File, int, int) error { return os.ErrPermission }

	_, err = RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	requireWrittenOver(t, store, path, "a: 1\n", "a: 2\n")
	assert.Equal(t, 1, viper.GetInt("a"))
}

// rollbackAfterReload returns the configuration file, which a reload changed
// from "a: 1" to "a: 2", the store, and the snapshot of "a: 1".
func rollbackAfterReload(t *testing.T) (string, *FileSnapshotStore, *Snapshot) {
	t.Helper()
	path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	replaceAndReload(t, path, "a: 2\n")
	return path, store, snap
}

// The copy is on stable storage before the file is replaced, and the
// replacement before the rollback reports success.
func TestRollbackTo_SyncsTheCopyAndTheReplacement(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	dir := filepath.Dir(path)
	steps := recordFileSteps(t)
	_, err := RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	var order []string
	for _, step := range steps.done {
		switch step {
		case "sync directory " + store.root:
			order = append(order, "snapshot")
		case "sync directory " + dir:
			order = append(order, "directory")
		case "rename " + path:
			order = append(order, "replace")
		}
	}
	assert.Equal(t, []string{"snapshot", "directory", "replace", "directory"}, order)
}

// A directory that cannot be synced is an error. Before the copy is durable
// the file is not replaced.
func TestRollbackTo_StopsWhenTheDirectoryCannotBeSynced(t *testing.T) {
	for _, tc := range []struct {
		name   string
		failAt int
		want   string
	}{
		{"for the copy", 2, "a: 2\n"},
		{"for the replacement", 3, "a: 1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, store, snap := rollbackAfterReload(t)
			steps := recordFileSteps(t)
			steps.fail, steps.failAt = "sync directory", tc.failAt
			undo, err := RollbackTo(store, snap.ID, "tester", nil)
			require.ErrorIs(t, err, errFileStep)
			assert.NotEmpty(t, undo)
			requireFile(t, path, tc.want)
			assert.Equal(t, 2, viper.GetInt("a"), "the running configuration stays")
			requireNoTemporaryFile(t, filepath.Dir(path))
		})
	}
}

// The snapshot that undoes a rollback holds the content the running
// configuration was read from, also when the file holds an edit that does not
// load; the copy set aside holds that edit.
func TestRollbackTo_UndoHoldsTheRunningContent(t *testing.T) {
	for name, edit := range map[string]string{
		"an edit that does not load": "a: [broken\n",
		"an edit that was not read":  "a: 3\n",
	} {
		t.Run(name, func(t *testing.T) {
			path, store, snap := rollbackAfterReload(t)
			require.NoError(t, os.WriteFile(path, []byte(edit), 0o600))

			undo, err := RollbackTo(store, snap.ID, "tester", nil)
			require.NoError(t, err)
			requireFile(t, path, "a: 1\n")
			saved, err := store.Get(undo)
			require.NoError(t, err)
			assert.Equal(t, "a: 2\n", string(saved.FileContent))
			copies, err := filepath.Glob(path + ".rolled-back-*")
			require.NoError(t, err)
			require.Len(t, copies, 1)
			requireFile(t, copies[0], edit)

			_, err = RollbackTo(store, undo, "tester", nil)
			require.NoError(t, err)
			requireFile(t, path, "a: 2\n")
			assert.Equal(t, 2, viper.GetInt("a"))
		})
	}
}

// requireUntouched checks that a refused rollback wrote nothing: the file at
// path holds want, alone in its directory, and the store one snapshot.
func requireUntouched(t *testing.T, store *FileSnapshotStore, path, want string) {
	t.Helper()
	requireFile(t, path, want)
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, entries, 1)
	all, err := store.List(0)
	require.NoError(t, err)
	assert.Len(t, all, 1, "a refused rollback takes no snapshot")
}

// When it is not known what the running configuration was read from, the
// rollback could not be undone, so it is refused.
func TestRollbackTo_RefusesWhenTheRunningContentIsUnknown(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	known := loadedFile
	t.Cleanup(func() { loadedFile = known })
	loadedFile.content = nil

	undo, err := RollbackTo(store, snap.ID, "tester", nil)
	var invalid ErrInvalidSnapshotConfig
	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, "snapshot.file_content", invalid.Field)
	assert.Empty(t, undo)
	requireUntouched(t, store, path, "a: 2\n")
	assert.Equal(t, 2, viper.GetInt("a"))
}

// Content is checked in the format the live configuration is read in. The
// setting config-type does not decide that one; viper.SetConfigType does, and
// without it the name of the file.
func TestRollbackTo_ChecksTheFormatTheFileIsReadIn(t *testing.T) {
	const asYAML, asJSON = "a: 1\n", "{\"a\": 2}\n"
	t.Run("the setting config-type", func(t *testing.T) {
		path := loadRollbackConfig(t, "config.json", asJSON)
		viper.Set("config-type", "yaml")
		store := newTestStore(t)
		snap, err := captureWith(store, "manual", "tester", []byte(asYAML))
		require.NoError(t, err)

		_, err = RollbackTo(store, snap.ID, "tester", nil)
		var invalid ErrSnapshotContentInvalid
		require.ErrorAs(t, err, &invalid)
		requireUntouched(t, store, path, asJSON)
		assert.Equal(t, 2, viper.GetInt("a"))
	})
	t.Run("the format set on Viper", func(t *testing.T) {
		path := loadRollbackConfig(t, "config.json", asJSON)
		viper.SetConfigType("yaml")
		store := newTestStore(t)
		snap, err := captureWith(store, "manual", "tester", []byte(asYAML))
		require.NoError(t, err)

		_, err = RollbackTo(store, snap.ID, "tester", nil)
		require.NoError(t, err)
		requireFile(t, path, asYAML)
		assert.Equal(t, 1, viper.GetInt("a"))
	})
}

// A snapshot of another configuration file than the active one is refused:
// its content would not be what a reload reads.
func TestRollbackTo_RefusesAnotherConfigurationFile(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	other := filepath.Join(t.TempDir(), "other.yaml")
	require.NoError(t, os.WriteFile(other, []byte("a: 9\n"), 0o600))
	viper.SetConfigFile(other)
	require.NoError(t, ReadConfigFile())

	undo, err := RollbackTo(store, snap.ID, "tester", nil)
	var invalid ErrInvalidSnapshotConfig
	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, "snapshot.source_path", invalid.Field)
	assert.Contains(t, err.Error(), path)
	assert.Contains(t, err.Error(), other)
	assert.Empty(t, undo)
	requireUntouched(t, store, path, "a: 2\n")
	requireUntouched(t, store, other, "a: 9\n")
	assert.Equal(t, 9, viper.GetInt("a"))
}

// linkedConfigs returns two configuration files whose paths are equal once they
// are cleaned: <dir>/config.yaml, and the one in the directory above the one
// that <dir>/link names.
func linkedConfigs(t *testing.T) (plain, throughLink string) {
	t.Helper()
	dir, elsewhere := t.TempDir(), t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(elsewhere, "release"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(elsewhere, "release"), filepath.Join(dir, "link")))
	plain, throughLink = filepath.Join(dir, "config.yaml"), dir+"/link/../config.yaml"
	require.NoError(t, os.WriteFile(plain, []byte("a: 8\n"), 0o600))
	require.NoError(t, os.WriteFile(throughLink, []byte("a: 9\n"), 0o600))
	require.Equal(t, plain, filepath.Clean(throughLink))
	return plain, throughLink
}

// Two paths of different files can be equal once they are cleaned. A snapshot of
// the one is no snapshot of the other.
func TestRollbackTo_RefusesAFileOfTheSameCleanedPath(t *testing.T) {
	plain, throughLink := linkedConfigs(t)
	for _, tc := range []struct{ name, of, active string }{
		{"snapshot of the path through the link", throughLink, plain},
		{"active path through the link", plain, throughLink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			store, err := NewFileSnapshotStore(filepath.Join(t.TempDir(), "snapshots"))
			require.NoError(t, err)
			viper.SetConfigFile(tc.of)
			require.NoError(t, ReadConfigFile())
			snap, err := CaptureCurrent(store, "manual", "tester")
			require.NoError(t, err)
			viper.SetConfigFile(tc.active)
			require.NoError(t, ReadConfigFile())

			_, err = RollbackTo(store, snap.ID, "tester", nil)
			var invalid ErrInvalidSnapshotConfig
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, "snapshot.source_path", invalid.Field)
			requireFile(t, plain, "a: 8\n")
			requireFile(t, throughLink, "a: 9\n")
		})
	}
}

// One file can have paths that no cleaning makes equal. The rollback works on
// the path that is active now.
func TestRollbackTo_AcceptsAnotherPathOfTheSameFile(t *testing.T) {
	plain, throughLink := linkedConfigs(t)
	target, err := filepath.EvalSymlinks(throughLink)
	require.NoError(t, err)
	viper.Reset()
	t.Cleanup(viper.Reset)
	store, err := NewFileSnapshotStore(filepath.Join(t.TempDir(), "snapshots"))
	require.NoError(t, err)
	viper.SetConfigFile(throughLink)
	require.NoError(t, ReadConfigFile())
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(t, err)
	viper.SetConfigFile(target)
	require.NoError(t, os.WriteFile(target, []byte("a: 2\n"), 0o600))
	require.NoError(t, ReadConfigFile())

	_, err = RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	requireFile(t, target, "a: 9\n")
	requireFile(t, plain, "a: 8\n")
	assert.Equal(t, 9, viper.GetInt("a"))
}

// A store whose path has ".." after a symbolic link keeps its snapshots in the
// directory that the system finds at that path.
func TestFileSnapshotStore_KeepsToItsDirectoryBehindALink(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(elsewhere, "release"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(elsewhere, "release"), filepath.Join(dir, "link")))
	store, err := NewFileSnapshotStore(dir + "/link/../snapshots")
	require.NoError(t, err)
	require.NoError(t, store.Put(&Snapshot{ID: "one", FileContent: []byte("a: 1\n")}))
	list, err := store.List(0)
	require.NoError(t, err)
	assert.Len(t, list, 1)
	_, err = os.Stat(filepath.Join(elsewhere, "snapshots", "one.json"))
	require.NoError(t, err)
	_, err = os.Lstat(filepath.Join(dir, "snapshots"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

// Every rollback keeps its own copy: one made in the same second gets another
// name, and a file that already has the name stays.
func TestRollbackTo_NeverReplacesACopy(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	restore := rollbackTime
	t.Cleanup(func() { rollbackTime = restore })
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	rollbackTime = func() time.Time { return at }
	first := path + ".rolled-back-20260304T050607Z"
	require.NoError(t, os.WriteFile(first, []byte("kept\n"), 0o600))

	undo, err := RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	_, err = RollbackTo(store, undo, "tester", nil)
	require.NoError(t, err)

	requireFile(t, first, "kept\n")
	requireFile(t, first+"-2", "a: 2\n")
	requireFile(t, first+"-3", "a: 1\n")
	requireFile(t, path, "a: 2\n")
}

// A name that is a symbolic link is taken too: the copy is not written to
// the file it names.
func TestRollbackTo_TheCopyFollowsNoLink(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	restore := rollbackTime
	t.Cleanup(func() { rollbackTime = restore })
	rollbackTime = func() time.Time { return time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC) }
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	first := path + ".rolled-back-20260304T050607Z"
	require.NoError(t, os.Symlink(elsewhere, first))

	_, err := RollbackTo(store, snap.ID, "tester", nil)
	require.NoError(t, err)
	_, err = os.Stat(elsewhere)
	require.ErrorIs(t, err, os.ErrNotExist)
	requireFile(t, first+"-2", "a: 2\n")
}

// rollbackTarget stands in for the daemon's App.
type rollbackTarget struct {
	Name    string            `mapstructure:"name"`
	Cache   *rollbackCache    `mapstructure:"cache"`
	Labels  map[string]string `mapstructure:"labels"`
	Servers []rollbackServer  `mapstructure:"servers"`
	DNS     struct {
		TTL int `mapstructure:"ttl"`
	} `mapstructure:"dns"`
	rollbackBase `mapstructure:",squash"`
	Runtime      string `mapstructure:"-"`
}

type rollbackBase struct {
	Region string `mapstructure:"region"`
}

type rollbackCache struct {
	Size int    `mapstructure:"size"`
	Mode string `mapstructure:"mode"`
}

type rollbackServer struct {
	Port int  `mapstructure:"port"`
	TLS  bool `mapstructure:"tls"`
}

// A snapshot of a staged edit that does not load is refused before the
// working file, the live settings or the target change.
func TestRollbackTo_RefusesContentThatDoesNotLoad(t *testing.T) {
	cases := []struct{ name, file, working, staged string }{
		{"yaml syntax", "config.yaml", "dns:\n  ttl: 60\n", "dns: [s3cret\n"},
		{"json syntax", "config.json", "{\"dns\": {\"ttl\": 60}}", "{\"dns\": s3cret"},
		{"toml syntax", "config.toml", "[dns]\nttl = 60\n", "[dns\nttl = s3cret\n"},
		{"type of a value", "config.yaml", "dns:\n  ttl: 60\n", "dns:\n  ttl: s3cret\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := loadRollbackConfig(t, tc.file, tc.working)
			target := &rollbackTarget{}
			_, err := ReloadFromDisk(target)
			require.NoError(t, err)
			store := newTestStore(t)
			require.NoError(t, os.WriteFile(path, []byte(tc.staged), 0o600))
			snap, err := CaptureCurrent(store, "manual", "tester")
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, []byte(tc.working), 0o600))

			_, err = RollbackTo(store, snap.ID, "tester", target)
			var invalid ErrSnapshotContentInvalid
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, snap.ID, invalid.ID)
			require.Error(t, errors.Unwrap(err))
			assert.NotContains(t, err.Error(), "s3cret")
			requireFile(t, path, tc.working)
			assert.Equal(t, 60, viper.GetInt("dns.ttl"))
			assert.Equal(t, 60, target.DNS.TTL)
			all, err := store.List(0)
			require.NoError(t, err)
			assert.Len(t, all, 1, "a refused rollback takes no snapshot")
		})
	}
}

// What is recorded as loaded is what Viper decoded, also when another file is
// on disk by the time the snapshot is taken or a reload was refused.
func TestReadConfigFile_RecordsTheContentItDecoded(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "dns:\n  ttl: 60\n")
	store := newTestStore(t)
	require.NoError(t, os.WriteFile(path, []byte("dns:\n  ttl: wrong\n"), 0o600))
	_, err := ReloadFromDisk(&rollbackTarget{})
	require.Error(t, err)
	assert.Equal(t, 60, viper.GetInt("dns.ttl"))

	require.NoError(t, os.Remove(path))
	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, nil, "tester")
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, snapErr)
	snap, err := store.Get(id)
	require.NoError(t, err)
	assert.Equal(t, "dns:\n  ttl: 60\n", string(snap.FileContent))
}

// The file is also found on Viper's search path.
func TestReadConfigFile_SearchPath(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("a: 1\n"), 0o600))
	viper.SetConfigName("config")
	viper.AddConfigPath(filepath.Join(dir, "none"))
	var notFound viper.ConfigFileNotFoundError
	require.ErrorAs(t, ReadConfigFile(), &notFound)
	viper.AddConfigPath(dir)
	require.NoError(t, ReadConfigFile())
	assert.Equal(t, 1, viper.GetInt("a"))
	assert.Equal(t, "a: 1\n", string(loadedFile.content))
}

// An edit that was on disk, not loaded, when an update was persisted is not
// part of what a rollback of the next reload restores.
func TestRollbackTo_PersistedUpdateLeavesOutAStagedEdit(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "dns:\n  ttl: 60\nname: one\n")
	store := newTestStore(t)
	target := &rollbackTarget{}
	_, err := ReloadFromDisk(target)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(path, []byte("dns:\n  ttl: 60\nname: staged\n"), 0o600))
	_, err = ApplySection(target, "dns", map[string]string{"ttl": "75"}, true)
	require.NoError(t, err)
	assert.Equal(t, "one", target.Name)
	onDisk, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(onDisk), "staged", "the operator's edit stays in the file")

	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, target, "tester")
	require.NoError(t, snapErr)
	require.NoError(t, err)
	require.Equal(t, "staged", target.Name)

	_, err = RollbackTo(store, id, "tester", target)
	require.NoError(t, err)
	assert.Equal(t, "one", target.Name)
	assert.Equal(t, 75, target.DNS.TTL)
}

// A setting that only the later file states leaves the target with it: each
// field has the value it had before, also one platformd had filled in itself.
func TestRollbackTo_TargetDropsWhatTheFileDropped(t *testing.T) {
	const before = "dns:\n  ttl: 60\nservers:\n- port: 1\nlabels:\n  a: one\n"
	path := loadRollbackConfig(t, "config.yaml", before)
	target := &rollbackTarget{Name: "computed", Runtime: "kept"}
	_, err := ReloadFromDisk(target)
	require.NoError(t, err)
	store := newTestStore(t)

	require.NoError(t, os.WriteFile(path, []byte(
		"name: later\nregion: later\ncache:\n  size: 5\nservers:\n- port: 1\n  tls: true\nlabels:\n  a: one\n  b: two\n"), 0o600))
	_, id, snapErr, err := ReloadFromDiskWithSnapshot(store, target, "tester")
	require.NoError(t, snapErr)
	require.NoError(t, err)
	require.Equal(t, "later", target.Name)
	require.Equal(t, "later", target.Region)
	require.Equal(t, 5, target.Cache.Size)
	require.True(t, target.Servers[0].TLS)
	require.Len(t, target.Labels, 2)
	assert.Zero(t, target.DNS.TTL, "a reload drops a setting too")

	_, err = RollbackTo(store, id, "tester", target)
	require.NoError(t, err)
	assert.Equal(t, "computed", target.Name)
	assert.Empty(t, target.Region)
	assert.Nil(t, target.Cache, "the section did not exist before")
	assert.Equal(t, []rollbackServer{{Port: 1}}, target.Servers)
	assert.Equal(t, map[string]string{"a": "one"}, target.Labels)
	assert.Equal(t, 60, target.DNS.TTL)
	assert.Equal(t, "kept", target.Runtime)
}

// A section that keeps one of its settings stays, and keeps what platformd
// put in the fields no file ever stated.
func TestReloadFromDisk_TargetKeepsTheRestOfASection(t *testing.T) {
	path := loadRollbackConfig(t, "config.yaml", "cache:\n  size: 5\n")
	cache := &rollbackCache{Mode: "computed"}
	target := &rollbackTarget{Cache: cache}
	for _, step := range []struct {
		file string
		want rollbackCache
	}{
		{"cache:\n  size: 5\n", rollbackCache{Size: 5, Mode: "computed"}},
		{"cache:\n  size: 6\n  mode: stated\n", rollbackCache{Size: 6, Mode: "stated"}},
		{"cache:\n  size: 7\n", rollbackCache{Size: 7, Mode: "computed"}},
		{"name: x\n", rollbackCache{Mode: "computed"}},
	} {
		require.NoError(t, os.WriteFile(path, []byte(step.file), 0o600))
		_, err := ReloadFromDisk(target)
		require.NoError(t, err)
		assert.Equal(t, step.want, *target.Cache)
		assert.Same(t, cache, target.Cache)
	}
}

// sectionTarget has a section in a section, both nil until a file states one
// of their settings.
type sectionTarget struct {
	Outer *outerSection `mapstructure:"outer"`
}

type outerSection struct {
	Mode  string         `mapstructure:"mode"`
	Size  int            `mapstructure:"size"`
	Inner *rollbackCache `mapstructure:"inner"`
}

// A section that did not exist goes away with the last of its settings, also
// when that is not the setting that brought it.
func TestReloadFromDisk_SectionGoesWithItsLastSetting(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []string
		want  []*outerSection
	}{
		{
			name:  "another setting replaces the first",
			files: []string{"outer:\n  size: 5\n", "outer:\n  mode: m\n", "name: x\n", "outer:\n  mode: n\n", "name: x\n"},
			want:  []*outerSection{{Size: 5}, {Mode: "m"}, nil, {Mode: "n"}, nil},
		},
		{
			name:  "the inner section goes first",
			files: []string{"outer:\n  inner:\n    size: 5\n", "outer:\n  mode: m\n", "name: x\n"},
			want:  []*outerSection{{Inner: &rollbackCache{Size: 5}}, {Mode: "m"}, nil},
		},
		{
			name:  "the inner section comes later",
			files: []string{"outer:\n  size: 5\n", "outer:\n  inner:\n    mode: i\n", "outer:\n  inner:\n    size: 1\n", "outer:\n  size: 6\n", "name: x\n"},
			want:  []*outerSection{{Size: 5}, {Inner: &rollbackCache{Mode: "i"}}, {Inner: &rollbackCache{Size: 1}}, {Size: 6}, nil},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := loadRollbackConfig(t, "config.yaml", "name: x\n")
			target := &sectionTarget{}
			_, err := ReloadFromDisk(target)
			require.NoError(t, err)
			for i, file := range tc.files {
				require.NoError(t, os.WriteFile(path, []byte(file), 0o600))
				_, err := ReloadFromDisk(target)
				require.NoError(t, err)
				assert.Equal(t, tc.want[i], target.Outer, "after file %d", i+1)
			}
		})
	}
}

// A persisted update writes the format the file is read in and records what it
// wrote, whatever the setting config-type of the file says. A snapshot taken
// after it holds the file as it is and can be restored.
func TestApplySection_RecordsTheWrittenFormat(t *testing.T) {
	for _, tc := range []struct{ name, file, readAs, content, want string }{
		{"json file that says yaml", "config.json", "", "{\"config-type\": \"yaml\", \"a\": 1}", "{\n  \"a\": 1,\n  \"config-type\": \"yaml\",\n  \"section\": {\n    \"key\": \"value\"\n  }\n}"},
		{"yaml file that says json", "config.yaml", "", "config-type: json\na: 1\n", "a: 1\nconfig-type: json\nsection:\n    key: value\n"},
		{"toml file that says yaml", "config.toml", "", "a = 1\nconfig-type = 'yaml'\n", "a = 1\nconfig-type = 'yaml'\n\n[section]\nkey = 'value'\n"},
		{"json file read as yaml", "config.json", "yaml", "{\"a\": 1}", "{\n  \"a\": 1,\n  \"section\": {\n    \"key\": \"value\"\n  }\n}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			path := filepath.Join(t.TempDir(), tc.file)
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o600))
			viper.SetConfigFile(path)
			if tc.readAs != "" {
				viper.SetConfigType(tc.readAs)
			}
			require.NoError(t, ReadConfigFile())
			store, err := NewFileSnapshotStore(filepath.Join(t.TempDir(), "snapshots"))
			require.NoError(t, err)

			_, err = ApplySection(nil, "section", map[string]string{"key": "value"}, true)
			require.NoError(t, err)
			requireFile(t, path, tc.want)
			snap, err := CaptureCurrent(store, "manual", "tester")
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(snap.FileContent))

			_, err = ApplySection(nil, "section", map[string]string{"key": "other"}, true)
			require.NoError(t, err)
			_, err = RollbackTo(store, snap.ID, "tester", nil)
			require.NoError(t, err)
			requireFile(t, path, tc.want)
			assert.Equal(t, "value", viper.GetString("section.key"))
		})
	}
}

// Where a file cannot be exchanged, and where the exchange fails, a persisted
// update writes over the file and leaves no copy. Without a store the copy is
// beside the file meanwhile; beside a file that is mounted alone it would go away
// with the container, so the update changes neither the file nor what runs.
func TestApplySection_WritesOverTheFileWithoutAnExchange(t *testing.T) {
	for name, without := range map[string]func(){
		"system": func() { exchangeSupported = false },
		"file system": func() {
			exchangeFiles = func(string, string) error { return errors.ErrUnsupported }
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := loadRollbackConfig(t, "config.yaml", "a: 1\n")
			origSupported, origExchange := exchangeSupported, exchangeFiles
			t.Cleanup(func() { exchangeSupported, exchangeFiles = origSupported, origExchange })
			without()

			mountedAloneIs(t, true)
			_, err := ApplySection(nil, "section", map[string]string{"key": "value"}, true)
			var refused ErrConfigFileNotReplaceable
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, path, refused.Path)
			require.ErrorIs(t, err, errors.ErrUnsupported)
			requireFile(t, path, "a: 1\n")
			assert.False(t, viper.IsSet("section.key"))

			store := newTestStore(t)
			_, _, snapErr, err := ApplySectionWithSnapshot(store, nil, "section", map[string]string{"key": "value"}, true, "tester")
			require.NoError(t, snapErr)
			require.NoError(t, err)
			requireWrittenOver(t, store, path, "a: 1\nsection:\n    key: value\n")
			assert.Equal(t, "value", viper.GetString("section.key"))

			mountedAlone = func(string) bool { return false }
			_, err = ApplySection(nil, "section", map[string]string{"key": "other"}, true)
			require.NoError(t, err)
			requireFile(t, path, "a: 1\nsection:\n    key: other\n")
			entries, err := os.ReadDir(filepath.Dir(path))
			require.NoError(t, err)
			assert.Len(t, entries, 1)
		})
	}
}

// When it cannot be shown that the file has no access control list, no new file
// takes its place: a rollback and a persisted update write over it. Without a safe
// place for the copy they are refused, and the error says why.
func TestConfigFile_StaysTheSameWhenItsACLCannotBeShown(t *testing.T) {
	for name, operation := range map[string]func(store SnapshotStore, id string) error{
		"rollback": func(store SnapshotStore, id string) error {
			_, err := RollbackTo(store, id, "tester", nil)
			return err
		},
		"section update": func(store SnapshotStore, _ string) error {
			_, _, _, err := ApplySectionWithSnapshot(store, nil, "section", map[string]string{"key": "value"}, true, "tester")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			path, store, snap := rollbackAfterReload(t)
			origRead := readACL
			t.Cleanup(func() { readACL = origRead })
			readACL = func(f *os.File) ([]byte, error) {
				return nil, &os.PathError{Op: "read ACL", Path: f.Name(), Err: errors.ErrUnsupported}
			}

			mountedAloneIs(t, true)
			before, err := os.Stat(path)
			require.NoError(t, err)

			err = operation(otherStore{store}, snap.ID)
			var acl ErrConfigFileACL
			require.ErrorAs(t, err, &acl)
			assert.Equal(t, path, acl.Path)
			assert.Contains(t, err.Error(), path)
			require.ErrorIs(t, err, errors.ErrUnsupported)
			requireWrittenOver(t, store, path, "a: 2\n")
			assert.Equal(t, 2, viper.GetInt("a"))
			assert.False(t, viper.IsSet("section.key"))

			require.NoError(t, operation(store, snap.ID))
			after, err := os.Stat(path)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after))
			content, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.NotEqual(t, "a: 2\n", string(content))
		})
	}
}
