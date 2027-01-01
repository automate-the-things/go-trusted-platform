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
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// otherStore is a snapshot store that is no FileSnapshotStore, so it keeps no
// copy.
type otherStore struct{ SnapshotStore }

// mountedAloneIs sets, for the length of the test, whether the configuration file
// is taken as mounted alone.
func mountedAloneIs(t *testing.T, alone bool) {
	t.Helper()
	restore := mountedAlone
	t.Cleanup(func() { mountedAlone = restore })
	mountedAlone = func(string) bool { return alone }
}

// withoutExchange makes each exchange fail as one of a mount point does.
func withoutExchange(t *testing.T) {
	t.Helper()
	restore := exchangeFiles
	t.Cleanup(func() { exchangeFiles = restore })
	exchangeFiles = func(string, string) error { return syscall.EBUSY }
}

// requireWrittenOver fails unless path holds content, alone in its directory, and
// the store has the copies and no record of an unfinished write.
func requireWrittenOver(t *testing.T, store *FileSnapshotStore, path, content string, copies ...string) {
	t.Helper()
	requireFile(t, path, content)
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, entries, 1)
	assert.Equal(t, copies, copiesIn(t, store.root))
	_, err = os.Lstat(filepath.Join(store.root, unfinishedName))
	require.ErrorIs(t, err, os.ErrNotExist)
}

// copiesIn returns the contents of the private files in dir that are no snapshot.
func copiesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") || e.Name() == unfinishedName {
			continue
		}
		info, err := e.Info()
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		content, err := os.ReadFile(filepath.Join(dir, e.Name()))
		require.NoError(t, err)
		out = append(out, string(content))
	}
	return out
}

// failWrites makes the writes over a file fail half way: the first one, or each.
func failWrites(t *testing.T, each bool) {
	t.Helper()
	restore := writeFileAt
	t.Cleanup(func() { writeFileAt = restore })
	failed := false
	writeFileAt = func(f *os.File, content []byte, at int64) (int, error) {
		if failed && !each {
			return restore(f, content, at)
		}
		failed = true
		n, err := restore(f, content[:len(content)/2], at)
		return n, errors.Join(err, syscall.EIO)
	}
}

// A write that fails half way is undone: the file holds what it held, and no copy
// stays.
func TestWriteOver_PutsTheFileBackWhenTheWriteFails(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	replaceAndReload(t, path, inPlaceOld)
	withoutExchange(t)
	failWrites(t, false)

	undo, err := RollbackTo(store, snap.ID, "tester", nil)
	require.ErrorIs(t, err, syscall.EIO)
	assert.NotEmpty(t, undo)
	assert.False(t, errors.As(err, new(ErrConfigFileHalfWritten)))
	requireWrittenOver(t, store, path, inPlaceOld)
	assert.Equal(t, 2, viper.GetInt("a"))

	failWrites(t, false)
	_, _, _, err = ApplySectionWithSnapshot(store, nil, "section", map[string]string{"key": "value"}, true, "tester")
	require.ErrorIs(t, err, syscall.EIO)
	requireWrittenOver(t, store, path, inPlaceOld)
	assert.False(t, viper.IsSet("section.key"))
}

// A sync that fails is a failed write too.
func TestWriteOver_PutsTheFileBackWhenTheSyncFails(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	withoutExchange(t)
	restore := syncFile
	t.Cleanup(func() { syncFile = restore })
	failed := false
	syncFile = func(f *os.File) error {
		if f.Name() == path && !failed {
			failed = true
			return syscall.EIO
		}
		return restore(f)
	}
	_, err := RollbackTo(store, snap.ID, "tester", nil)
	require.ErrorIs(t, err, syscall.EIO)
	requireWrittenOver(t, store, path, "a: 2\n")
}

// When the file cannot be put back, the error names the copy, and the next start
// puts the file back from it.
func TestWriteOver_NamesTheCopyWhenTheFileCannotBePutBack(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	replaceAndReload(t, path, inPlaceOld)
	withoutExchange(t)
	restore := writeFileAt
	failWrites(t, true)

	_, err := RollbackTo(store, snap.ID, "tester", nil)
	var half ErrConfigFileHalfWritten
	require.ErrorAs(t, err, &half)
	require.ErrorIs(t, err, syscall.EIO)
	assert.Equal(t, path, half.Path)
	requireFile(t, half.SavedAs, inPlaceOld)
	assert.Contains(t, err.Error(), path)
	assert.Contains(t, err.Error(), half.SavedAs)
	assert.Equal(t, 2, viper.GetInt("a"))

	// It cannot be put back at the next start either.
	require.NoError(t, os.WriteFile(path, []byte("a: 5\na: 2\n"), 0o600))
	_, err = RestoreConfigFile(store.root)
	require.ErrorAs(t, err, &half)
	requireFile(t, half.SavedAs, inPlaceOld)

	writeFileAt = restore
	require.NoError(t, os.WriteFile(path, []byte("a: 5\na: 2\n"), 0o600))
	restored, err := RestoreConfigFile(store.root)
	require.NoError(t, err)
	assert.Equal(t, path, restored)
	requireFile(t, path, inPlaceOld)
	assert.Contains(t, copiesIn(t, store.root), "a: 5\na: 2\n")
}

// What another program wrote while the write failed stays.
func TestWriteOver_KeepsAnEditWhenTheWriteFails(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	withoutExchange(t)
	restore := writeFileAt
	t.Cleanup(func() { writeFileAt = restore })
	writeFileAt = func(*os.File, []byte, int64) (int, error) {
		require.NoError(t, os.WriteFile(path, []byte("edited: 7\n"), 0o600))
		return 0, syscall.EIO
	}
	_, err := RollbackTo(store, snap.ID, "tester", nil)
	require.ErrorIs(t, err, syscall.EIO)
	require.ErrorAs(t, err, new(ErrConfigFileChanged))
	requireWrittenOver(t, store, path, "edited: 7\n", "a: 2\n")
}

// An edit that comes after the write and does not parse is reported as an edit too,
// not only as a file that cannot be read.
func TestWriteOver_ReportsAnEditThatDoesNotParse(t *testing.T) {
	r := newRaceInPlace(t)
	r.when(afterWrite, func() { r.editInPlace("a: [\n") })
	_, err := RollbackTo(r.store, r.snap, "tester", nil)
	var changed ErrConfigFileChanged
	require.ErrorAs(t, err, &changed)
	assert.Empty(t, changed.SavedAs)
	requireWrittenOver(t, r.store, r.path, "a: [\n", "a: 2\n")
}

// A file that goes away is not written anew; the copy of it stays.
func TestWriteOver_StopsWhenTheFileGoesAway(t *testing.T) {
	r := newRaceInPlace(t)
	r.when(afterRead, func() { require.NoError(t, os.Remove(r.path)) })
	_, err := RollbackTo(r.store, r.snap, "tester", nil)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Lstat(r.path)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Equal(t, []string{"a: 2\n"}, r.storedCopies())
}

// A program that writes the file again and again does not get it written over.
func TestWriteOver_StopsWhenTheFileKeepsChanging(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	withoutExchange(t)
	restore := syncDir
	t.Cleanup(func() { syncDir = restore })
	content := "a: 3\n"
	syncDir = func(dir string) error {
		if dir == store.root {
			content = "#" + content
			require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		}
		return restore(dir)
	}
	_, err := RollbackTo(store, snap.ID, "tester", nil)
	require.ErrorIs(t, err, errKeepsChanging)
	requireFile(t, path, content)
	assert.Contains(t, copiesIn(t, store.root), "a: 2\n")
}

// A failure of the disk does not lead to a write over the file.
func TestWriteOver_IsNotTheAnswerToAFailingDisk(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	restore := exchangeFiles
	t.Cleanup(func() { exchangeFiles = restore })
	exchangeFiles = func(string, string) error { return syscall.EIO }

	_, err := RollbackTo(store, snap.ID, "tester", nil)
	require.ErrorIs(t, err, syscall.EIO)
	requireFile(t, path, "a: 2\n")
	assert.Empty(t, copiesIn(t, store.root))
}

// A store that cannot keep the copy is no reason to refuse, as long as there is a
// place beside the file.
func TestWriteOver_KeepsTheCopyBesideTheFileWithoutAStoreForIt(t *testing.T) {
	path, store, snap := rollbackAfterReload(t)
	withoutExchange(t)
	mountedAloneIs(t, false)
	_, err := RollbackTo(otherStore{store}, snap.ID, "tester", nil)
	require.NoError(t, err)
	requireFile(t, path, "a: 1\n")
	copies, err := filepath.Glob(path + ".rolled-back-*")
	require.NoError(t, err)
	require.Len(t, copies, 1)
	requireFile(t, copies[0], "a: 2\n")
}

// The start changes only a file that is partly written.
func TestRestoreConfigFile_LeavesOtherFilesAlone(t *testing.T) {
	const copied = "config.yaml.rolled-back-20260102T030405Z"
	for name, tc := range map[string]struct {
		holds, want string
		recordStays bool
		restored    bool
		fails       bool
		prepare     func(t *testing.T, root, path string)
	}{
		"the old file":              {holds: inPlaceOld, want: inPlaceOld},
		"the new file":              {holds: "a: 1\n", want: "a: 1\n"},
		"a repaired file":           {holds: "c: 9\n", want: "c: 9\n"},
		"a longer file":             {holds: inPlaceOld + "c: 9\n", want: inPlaceOld + "c: 9\n"},
		"a partly written file":     {holds: "a: 5\na: 2\n", want: inPlaceOld, restored: true},
		"a part that reads as zero": {holds: "a: \x00\x00a: 2\n", want: inPlaceOld, restored: true},
		"no record": {holds: "a: 5\na: 2\n", want: "a: 5\na: 2\n", prepare: func(t *testing.T, root, _ string) {
			require.NoError(t, os.Remove(filepath.Join(root, unfinishedName)))
		}},
		"no copy": {holds: "a: 5\na: 2\n", want: "a: 5\na: 2\n", fails: true, recordStays: true, prepare: func(t *testing.T, root, _ string) {
			require.NoError(t, os.Remove(filepath.Join(root, copied)))
		}},
		"a record that does not read": {holds: "a: 5\na: 2\n", want: "a: 5\na: 2\n", fails: true, recordStays: true, prepare: func(t *testing.T, root, _ string) {
			require.NoError(t, os.WriteFile(filepath.Join(root, unfinishedName), []byte("{"), 0o600))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			store := newTestStore(t)
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.holds), 0o640))
			_, err := store.keepCopy(copied, []byte(inPlaceOld))
			require.NoError(t, err)
			require.NoError(t, store.beginWrite(unfinishedWrite{Path: path, Copy: copied, Content: []byte("a: 1\n")}))
			if tc.prepare != nil {
				tc.prepare(t, store.root, path)
			}

			restored, err := RestoreConfigFile(store.root)
			assert.Equal(t, tc.fails, err != nil, "%v", err)
			assert.Equal(t, tc.restored, restored == path)
			requireFile(t, path, tc.want)
			_, err = os.Lstat(filepath.Join(store.root, unfinishedName))
			assert.Equal(t, tc.recordStays, err == nil)
		})
	}
}

// A first start has no directory, and a file that is not there keeps the record
// for a start that has it.
func TestRestoreConfigFile_WithoutDirectoryOrFile(t *testing.T) {
	restored, err := RestoreConfigFile(filepath.Join(t.TempDir(), "missing"))
	require.NoError(t, err)
	assert.Empty(t, restored)

	store := newTestStore(t)
	require.NoError(t, store.beginWrite(unfinishedWrite{Path: filepath.Join(t.TempDir(), "config.yaml"), Copy: "copy"}))
	restored, err = RestoreConfigFile(store.root)
	require.NoError(t, err)
	assert.Empty(t, restored)
	_, err = os.Lstat(filepath.Join(store.root, unfinishedName))
	require.NoError(t, err)
}
