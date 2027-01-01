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
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The crash cases and the race cases of the snapshot store, the rollback and
// the persisted section update. Each line of a table has one test, found by the
// name of the line; TestRollbackCases_EachLineHasOneTest compares the two.

// crashCase is a moment between two steps that touch the disk.
type crashCase struct {
	name string
	// operation is a key of crashOperations.
	operation string
	// before is the step that the crash comes before, "" for a crash after
	// the operation returned.
	before string
	// holds says what a reader finds after the crash.
	holds string
	// told says whether the caller was told of success before the crash.
	told bool
}

var crashCases = []crashCase{
	{"store/nothing made", "store", "make directory above", "the next start makes both directories and a snapshot put there stays", false},
	{"store/first level made", "store", "make store", "the next start makes the other directory and a snapshot put there stays", false},
	{"store/directories made", "store", "sync directory above", "the next start syncs both names and a snapshot put there stays", false},
	{"store/store directory synced into its parent", "store", "sync root", "the next start syncs both names and a snapshot put there stays", false},
	{"store/returned", "store", "", "a snapshot put there stays", true},
	{"put/file made", "put", "access of new file", "the snapshot is not there", false},
	{"put/file written", "put", "sync new file", "the snapshot is not there", false},
	{"put/file synced", "put", "close new file", "the snapshot is not there", false},
	{"put/file closed", "put", "rename to snapshot", "the snapshot is not there", false},
	{"put/file renamed", "put", "sync store", "the snapshot is whole, or not there after a loss of power", false},
	{"put/returned", "put", "", "the snapshot is whole", true},
	{"delete/nothing done", "delete", "remove snapshot", "the snapshot is whole", false},
	{"delete/file removed", "delete", "sync store", "the snapshot is not there, or whole after a loss of power", false},
	{"delete/returned", "delete", "", "the snapshot is not there", true},
	{"rollback/undo snapshot made", "rollback", "access of new file", "the file is the old one", false},
	{"rollback/undo snapshot written", "rollback", "sync new file", "the file is the old one", false},
	{"rollback/undo snapshot synced", "rollback", "close new file", "the file is the old one", false},
	{"rollback/undo snapshot closed", "rollback", "rename to snapshot", "the file is the old one", false},
	{"rollback/undo snapshot renamed", "rollback", "sync store", "the file is the old one", false},
	{"rollback/copy made", "rollback", "access of copy", "the file is the old one", false},
	{"rollback/copy written", "rollback", "sync copy", "the file is the old one", false},
	{"rollback/copy synced", "rollback", "close copy", "the file is the old one", false},
	{"rollback/copy closed", "rollback", "sync directory", "the file is the old one", false},
	{"rollback/new file made", "rollback", "access of replacement", "the file is the old one", false},
	{"rollback/new file written", "rollback", "owner of replacement", "the file is the old one", false},
	{"rollback/new file has its access", "rollback", "sync replacement", "the file is the old one", false},
	{"rollback/new file synced", "rollback", "close replacement", "the file is the old one", false},
	{"rollback/new file closed", "rollback", "exchange with file", "the file is the old one", false},
	{"rollback/files exchanged", "rollback", "access of displaced file", "the file is the new one, or the old one after a loss of power; the old content has a name", false},
	{"rollback/displaced file has its access", "rollback", "sync displaced file", "the file is the new one, or the old one after a loss of power; the old content has a name", false},
	{"rollback/displaced file synced", "rollback", "close displaced file", "the file is the new one, or the old one after a loss of power; the old content has a name", false},
	{"rollback/displaced file closed", "rollback", "rename to copy", "the file is the new one, or the old one after a loss of power; the old content has a name", false},
	{"rollback/displaced file renamed to the copy", "rollback", "sync directory again", "the file is the new one, or the old one after a loss of power; the old content has a name", false},
	{"rollback/returned", "rollback", "", "the file is the new one; the old content is in the copy", true},
	{"edited rollback/files exchanged, not compared", "edited rollback", "access of displaced file", "the edit has a name, and so has the content before it", false},
	{"edited rollback/edited file has its access", "edited rollback", "sync displaced file", "the edit has a name, and so has the content before it", false},
	{"edited rollback/edited file synced", "edited rollback", "close displaced file", "the edit has a name, and so has the content before it", false},
	{"edited rollback/edited file closed", "edited rollback", "sync directory", "the edit has a name, and so has the content before it", false},
	{"edited rollback/returned", "edited rollback", "", "the edit has a name, and so has the content before it; the caller was told of the edit", true},
	{"section update/new file made", "section update", "access of replacement", "the file is the old one", false},
	{"section update/new file written", "section update", "owner of replacement", "the file is the old one", false},
	{"section update/new file has its access", "section update", "sync replacement", "the file is the old one", false},
	{"section update/new file synced", "section update", "close replacement", "the file is the old one", false},
	{"section update/new file closed", "section update", "exchange with file", "the file is the old one", false},
	{"section update/files exchanged", "section update", "remove displaced file", "the file holds the update, or the old content after a loss of power", false},
	{"section update/displaced file removed", "section update", "sync directory", "the file holds the update, or the old content after a loss of power", false},
	{"section update/returned", "section update", "", "the file holds the update", true},
	{"edited section update/files exchanged, not compared", "edited section update", "access of displaced file", "the edit has a name, and the file is whole", false},
	{"edited section update/edited file has its access", "edited section update", "sync displaced file", "the edit has a name, and the file is whole", false},
	{"edited section update/edited file synced", "edited section update", "close displaced file", "the edit has a name, and the file is whole", false},
	{"edited section update/edited file closed", "edited section update", "sync directory", "the edit has a name, and the file is whole", false},
	{"edited section update/returned", "edited section update", "", "the edit has a name, and the file is whole; the caller was told of the edit", true},
}

var crashTests = map[string]func(*testing.T, crashCase){
	"store/nothing made":                                  storeCrash,
	"store/first level made":                              storeCrash,
	"store/directories made":                              storeCrash,
	"store/store directory synced into its parent":        storeCrash,
	"store/returned":                                      storeCrash,
	"put/file made":                                       putCrash(false, false),
	"put/file written":                                    putCrash(false, false),
	"put/file synced":                                     putCrash(false, false),
	"put/file closed":                                     putCrash(false, false),
	"put/file renamed":                                    putCrash(true, false),
	"put/returned":                                        putCrash(true, true),
	"delete/nothing done":                                 putCrash(true, true),
	"delete/file removed":                                 putCrash(false, true),
	"delete/returned":                                     putCrash(false, false),
	"rollback/undo snapshot made":                         rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/undo snapshot written":                      rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/undo snapshot synced":                       rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/undo snapshot closed":                       rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/undo snapshot renamed":                      rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/copy made":                                  rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/copy written":                               rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/copy synced":                                rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/copy closed":                                rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/new file made":                              rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/new file written":                           rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/new file has its access":                    rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/new file synced":                            rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/new file closed":                            rollbackCrash("a: 2\n", "a: 2\n"),
	"rollback/files exchanged":                            rollbackCrash("a: 1\n", "a: 2\n"),
	"rollback/displaced file has its access":              rollbackCrash("a: 1\n", "a: 2\n"),
	"rollback/displaced file synced":                      rollbackCrash("a: 1\n", "a: 2\n"),
	"rollback/displaced file closed":                      rollbackCrash("a: 1\n", "a: 2\n"),
	"rollback/displaced file renamed to the copy":         rollbackCrash("a: 1\n", "a: 2\n"),
	"rollback/returned":                                   rollbackCrash("a: 1\n", "a: 1\n"),
	"edited rollback/files exchanged, not compared":       editedRollbackCrash,
	"edited rollback/edited file has its access":          editedRollbackCrash,
	"edited rollback/edited file synced":                  editedRollbackCrash,
	"edited rollback/edited file closed":                  editedRollbackCrash,
	"edited rollback/returned":                            editedRollbackCrash,
	"section update/new file made":                        sectionCrash("a: 2\n", "a: 2\n"),
	"section update/new file written":                     sectionCrash("a: 2\n", "a: 2\n"),
	"section update/new file has its access":              sectionCrash("a: 2\n", "a: 2\n"),
	"section update/new file synced":                      sectionCrash("a: 2\n", "a: 2\n"),
	"section update/new file closed":                      sectionCrash("a: 2\n", "a: 2\n"),
	"section update/files exchanged":                      sectionCrash(updatedContent, "a: 2\n"),
	"section update/displaced file removed":               sectionCrash(updatedContent, "a: 2\n"),
	"section update/returned":                             sectionCrash(updatedContent, updatedContent),
	"edited section update/files exchanged, not compared": editedSectionCrash,
	"edited section update/edited file has its access":    editedSectionCrash,
	"edited section update/edited file synced":            editedSectionCrash,
	"edited section update/edited file closed":            editedSectionCrash,
	"edited section update/returned":                      editedSectionCrash,
}

// raceCase is another writer or reader at a moment of an operation.
type raceCase struct {
	name  string
	holds string
}

var raceCases = []raceCase{
	{"rollback/in-place edit/between read and rename", "the edit is in a file beside it and the caller is told"},
	{"rollback/in-place edit/after the rename", "the edit is in the file and runs, and the caller is told"},
	{"rollback/in-place edit/after the comparison", "the edit is in the file and runs, and the caller is told"},
	{"rollback/replaced file/between read and rename", "the edit is in a file beside it and the caller is told"},
	{"rollback/replaced file/after the rename", "the edit is in the file and runs, and the caller is told"},
	{"rollback/replaced file/after the comparison", "the edit is in the file and runs, and the caller is told"},
	{"rollback/edit through a file opened before/after the rename", "the edit is in a file beside it and the caller is told"},
	{"rollback/edit through a file opened before/after the comparison", "the edit is in a file beside it and the caller is told"},
	{"rollback/edit through a file opened before/between read and rename", "the edit is in a file beside it and the caller is told"},
	{"rollback/edit through a file opened before/before the read", "the edit is in the copy, and as the editor can still write, its file is kept and the caller is told"},
	{"rollback/link to another file/before the read", "the file the link names now is rolled back"},
	{"rollback/link to another file/between read and rename", "the file the link names now stays and runs, and the caller is told"},
	{"rollback/link to another file/after the rename", "the file the link names now stays and runs, and the caller is told"},
	{"rollback/link to another file/after the comparison", "the file the link names now stays and runs, and the caller is told"},
	{"rollback/access taken away/between read and rename", "the new file is closed to the same users, and the caller is told"},
	{"rollback/in-place edit/before the read", "the edit is in the copy"},
	{"rollback/replaced file/before the read", "the edit is in the copy"},
	{"rollback/second rollback/before the read", "the rollbacks follow each other, each with its copy"},
	{"rollback/second rollback/between read and rename", "the second rollback waits for the first"},
	{"rollback/second rollback/after the rename", "the second rollback waits for the first"},
	{"rollback/section update/before the read", "the update is in the copy and in the undo snapshot"},
	{"rollback/section update/between read and rename", "the update waits and is made on the restored file"},
	{"rollback/section update/after the rename", "the update waits and is made on the restored file"},
	{"rollback/reload/before the read", "the reload is undone by the rollback"},
	{"rollback/reload/between read and rename", "the reload waits and reads the restored file"},
	{"rollback/reload/after the rename", "the reload waits and reads the restored file"},
	{"rollback/reader of live settings/before the read", "the reader has the settings in force"},
	{"rollback/reader of live settings/between read and rename", "the reader does not wait and has the settings in force"},
	{"rollback/reader of live settings/after the rename", "the reader does not wait and has the settings in force"},
	{"rollback/reader of live settings/while the settings are decoded", "the reader waits and has all the restored settings"},
	{"rollback/put of the snapshot/before the read", "the content put last is restored"},
	{"rollback/put of the snapshot/between read and rename", "the content read is restored whole"},
	{"rollback/put of the snapshot/after the rename", "the content read is restored whole"},
	{"rollback/delete of the snapshot/before the read", "the rollback is refused and the file stays"},
	{"rollback/delete of the snapshot/between read and rename", "the content read is restored"},
	{"rollback/delete of the snapshot/after the rename", "the content read is restored"},
	{"section update/in-place edit/before the read", "the update is made on the edited file"},
	{"section update/in-place edit/between read and rename", "the edit is in a file beside it and the caller is told"},
	{"section update/in-place edit/after the rename", "the edit is in the file, the update runs and the caller is told"},
	{"section update/in-place edit/after the comparison", "the edit is in the file, the update runs and the caller is told"},
	{"section update/replaced file/before the read", "the update is made on the edited file"},
	{"section update/replaced file/between read and rename", "the edit is in a file beside it and the caller is told"},
	{"section update/replaced file/after the rename", "the edit is in the file, the update runs and the caller is told"},
	{"section update/replaced file/after the comparison", "the edit is in the file, the update runs and the caller is told"},
	{"section update/edit through a file opened before/before the read", "the update is made on the edited file, and as the editor can still write, its file is kept and the caller is told"},
	{"section update/edit through a file opened before/between read and rename", "the edit is in a file beside it and the caller is told"},
	{"section update/edit through a file opened before/after the rename", "the edit is in a file beside it and the caller is told"},
	{"section update/edit through a file opened before/after the comparison", "the edit is in a file beside it and the caller is told"},
	{"section update/link to another file/before the read", "the file the link names now is updated"},
	{"section update/link to another file/between read and rename", "the file the link names now stays, the update runs and the caller is told"},
	{"section update/link to another file/after the rename", "the file the link names now stays, the update runs and the caller is told"},
	{"section update/access taken away/between read and rename", "the new file is closed to the same users, and the caller is told"},
	{"section update/second section update/before the read", "both updates are in the file"},
	{"section update/second section update/between read and rename", "the second update waits and is made on the updated file"},
	{"section update/second section update/after the rename", "the second update waits and is made on the updated file"},
	{"section update/rollback/before the read", "the update is made on the restored file"},
	{"section update/rollback/between read and rename", "the rollback waits and keeps the update in its copy"},
	{"section update/rollback/after the rename", "the rollback waits and keeps the update in its copy"},
	{"section update/reload/before the read", "the update is made on the reloaded file"},
	{"section update/reload/between read and rename", "the reload waits and reads the updated file"},
	{"section update/reload/after the rename", "the reload waits and reads the updated file"},
	{"section update/reader of live settings/before the read", "the reader has the settings in force"},
	{"section update/reader of live settings/between read and rename", "the reader does not wait and has the settings in force"},
	{"section update/reader of live settings/after the rename", "the reader does not wait and has the settings in force"},
	{"section update/reader of live settings/while the settings are decoded", "the reader waits and has all the updated settings"},
}

var raceTests = map[string]func(*testing.T){
	"rollback/in-place edit/between read and rename": func(t *testing.T) {
		r := newRace(t)
		r.when(beforeRename, func() { r.editInPlace("a: 3\n") })
		r.rollbackTold("a: 3\n")
		r.requireDone("a: 1\n", 1, "a: 2\n", "a: 3\n")
	},
	"rollback/in-place edit/after the rename": func(t *testing.T) {
		r := newRace(t)
		r.when(afterRename, func() { r.editInPlace("a: 3\n") })
		r.rollbackTold("")
		r.requireDone("a: 3\n", 3, "a: 2\n")
	},
	"rollback/in-place edit/after the comparison": func(t *testing.T) {
		r := newRace(t)
		r.when(afterCompare, func() { r.editInPlace("a: 3\n") })
		r.rollbackTold("")
		r.requireDone("a: 3\n", 3, "a: 2\n")
	},
	"rollback/replaced file/between read and rename": func(t *testing.T) {
		r := newRace(t)
		r.when(beforeRename, func() { r.replaceByRename("a: 3\n") })
		r.rollbackTold("a: 3\n")
		r.requireDone("a: 1\n", 1, "a: 2\n", "a: 3\n")
	},
	"rollback/replaced file/after the rename": func(t *testing.T) {
		r := newRace(t)
		r.when(afterRename, func() { r.replaceByRename("a: 3\n") })
		r.rollbackTold("")
		r.requireDone("a: 3\n", 3, "a: 2\n")
	},
	"rollback/replaced file/after the comparison": func(t *testing.T) {
		r := newRace(t)
		r.when(afterCompare, func() { r.replaceByRename("a: 3\n") })
		r.rollbackTold("")
		r.requireDone("a: 3\n", 3, "a: 2\n")
	},
	"rollback/edit through a file opened before/after the rename": func(t *testing.T) {
		r := newRace(t)
		write := r.openedEditor("a: 3\n")
		r.when(afterRename, write)
		r.rollbackTold("a: 3\n")
		r.requireDone("a: 1\n", 1, "a: 2\n", "a: 3\n")
	},
	"rollback/edit through a file opened before/after the comparison": func(t *testing.T) {
		r := newRace(t)
		write := r.openedEditor("a: 3\n")
		r.when(afterCompare, write)
		r.rollbackTold("a: 3\n")
		r.requireDone("a: 1\n", 1, "a: 2\n", "a: 3\n")
	},
	"rollback/edit through a file opened before/between read and rename": func(t *testing.T) {
		r := newRace(t)
		write := r.openedEditor("a: 3\n")
		r.when(beforeRename, write)
		r.rollbackTold("a: 3\n")
		r.requireDone("a: 1\n", 1, "a: 2\n", "a: 3\n")
	},
	"rollback/edit through a file opened before/before the read": func(t *testing.T) {
		r := newRace(t)
		r.openedEditor("a: 3\n")()
		r.rollbackTold("a: 3\n")
		r.requireDone("a: 1\n", 1, "a: 3\n", "a: 3\n")
	},
	"rollback/link to another file/before the read": func(t *testing.T) {
		r := newRace(t)
		other := r.linkToOther()
		other()
		r.rollback()
		requireFile(t, r.link, "a: 1\n")
		requireFile(t, r.path, "a: 2\n")
		assert.Equal(t, 1, viper.GetInt("a"))
	},
	"rollback/link to another file/between read and rename": func(t *testing.T) {
		r := newRace(t)
		r.when(beforeRename, r.linkToOther())
		r.rollbackTold("")
		requireFile(t, r.link, "a: 3\n")
		assert.Equal(t, 3, viper.GetInt("a"))
		assert.Equal(t, []string{"a: 2\n"}, r.copies())
	},
	"rollback/link to another file/after the rename": func(t *testing.T) {
		r := newRace(t)
		r.when(afterRename, r.linkToOther())
		r.rollbackTold("")
		requireFile(t, r.link, "a: 3\n")
		assert.Equal(t, 3, viper.GetInt("a"))
		assert.Equal(t, []string{"a: 2\n"}, r.copies())
	},
	"rollback/link to another file/after the comparison": func(t *testing.T) {
		r := newRace(t)
		r.when(afterCompare, r.linkToOther())
		r.rollbackTold("")
		requireFile(t, r.link, "a: 3\n")
		assert.Equal(t, 3, viper.GetInt("a"))
		assert.Equal(t, []string{"a: 2\n"}, r.copies())
	},
	"rollback/access taken away/between read and rename": func(t *testing.T) {
		r := newRace(t)
		require.NoError(t, os.Chmod(r.path, 0o644))
		r.when(beforeRename, func() { require.NoError(t, os.Chmod(r.path, 0o600)) })
		r.rollbackTold("a: 2\n")
		r.requireDone("a: 1\n", 1, "a: 2\n", "a: 2\n")
		info, err := os.Stat(r.path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	},
	"rollback/in-place edit/before the read": func(t *testing.T) {
		r := newRace(t)
		r.editInPlace("a: 3\n")
		r.rollback()
		r.requireDone("a: 1\n", 1, "a: 3\n")
	},
	"rollback/replaced file/before the read": func(t *testing.T) {
		r := newRace(t)
		r.replaceByRename("a: 3\n")
		r.rollback()
		r.requireDone("a: 1\n", 1, "a: 3\n")
	},
	"rollback/second rollback/before the read": func(t *testing.T) {
		r := newRace(t)
		r.rollback()
		r.requireDone("a: 1\n", 1, "a: 2\n")
		r.rollback()
		r.requireDone("a: 1\n", 1, "a: 1\n", "a: 2\n")
	},
	"rollback/second rollback/between read and rename": func(t *testing.T) { raceSecondRollback(t, beforeRename) },
	"rollback/second rollback/after the rename":        func(t *testing.T) { raceSecondRollback(t, afterRename) },
	"rollback/section update/before the read": func(t *testing.T) {
		r := newRace(t)
		r.updateSection()
		r.rollback()
		r.requireDone("a: 1\n", 1, "a: 2\nsection:\n    key: value\n")
		undo, err := r.store.Get(r.undo)
		require.NoError(t, err)
		assert.Equal(t, "a: 2\nsection:\n    key: value\n", string(undo.FileContent))
	},
	"rollback/section update/between read and rename": func(t *testing.T) { raceSectionUpdate(t, beforeRename) },
	"rollback/section update/after the rename":        func(t *testing.T) { raceSectionUpdate(t, afterRename) },
	"rollback/reload/before the read": func(t *testing.T) {
		r := newRace(t)
		r.editInPlace("a: 3\n")
		r.reload()
		require.Equal(t, 3, viper.GetInt("a"))
		r.rollback()
		r.requireDone("a: 1\n", 1, "a: 3\n")
	},
	"rollback/reload/between read and rename":                         func(t *testing.T) { raceReload(t, beforeRename) },
	"rollback/reload/after the rename":                                func(t *testing.T) { raceReload(t, afterRename) },
	"rollback/reader of live settings/before the read":                func(t *testing.T) { rollbackWithReader(t, "") },
	"rollback/reader of live settings/between read and rename":        func(t *testing.T) { rollbackWithReader(t, beforeRename) },
	"rollback/reader of live settings/after the rename":               func(t *testing.T) { rollbackWithReader(t, afterRename) },
	"rollback/reader of live settings/while the settings are decoded": func(t *testing.T) { rollbackWithReader(t, duringDecode) },
	"rollback/put of the snapshot/before the read": func(t *testing.T) {
		r := newRace(t)
		r.putAgain("a: 7\n")
		r.rollback()
		r.requireDone("a: 7\n", 7, "a: 2\n")
	},
	"rollback/put of the snapshot/between read and rename": func(t *testing.T) { raceWithSnapshot(t, beforeRename, (*race).putSeven) },
	"rollback/put of the snapshot/after the rename":        func(t *testing.T) { raceWithSnapshot(t, afterRename, (*race).putSeven) },
	"rollback/delete of the snapshot/before the read": func(t *testing.T) {
		r := newRace(t)
		r.deleteSnapshot()
		_, err := RollbackTo(r.store, r.snap, "tester", nil)
		require.ErrorAs(t, err, new(ErrSnapshotNotFound))
		requireFile(t, r.path, "a: 2\n")
		assert.Empty(t, r.copies())
	},
	"rollback/delete of the snapshot/between read and rename": func(t *testing.T) { raceWithSnapshot(t, beforeRename, (*race).deleteSnapshot) },
	"rollback/delete of the snapshot/after the rename":        func(t *testing.T) { raceWithSnapshot(t, afterRename, (*race).deleteSnapshot) },
	"section update/in-place edit/before the read": func(t *testing.T) {
		r := newRace(t)
		r.editInPlace("a: 3\n")
		r.updateSection()
		r.requireDone("a: 3\nsection:\n    key: value\n", 2)
	},
	"section update/in-place edit/between read and rename": func(t *testing.T) {
		r := newRace(t)
		r.when(beforeRename, func() { r.editInPlace("a: 3\n") })
		r.updateTold("a: 3\n")
		r.requireDone(updatedContent, 2, "a: 3\n")
	},
	"section update/in-place edit/after the rename": func(t *testing.T) {
		r := newRace(t)
		r.when(afterRename, func() { r.editInPlace("a: 3\n") })
		r.updateTold("")
		r.requireDone("a: 3\n", 2)
	},
	"section update/in-place edit/after the comparison": func(t *testing.T) {
		r := newRace(t)
		r.when(afterCompare, func() { r.editInPlace("a: 3\n") })
		r.updateTold("")
		r.requireDone("a: 3\n", 2)
	},
	"section update/replaced file/before the read": func(t *testing.T) {
		r := newRace(t)
		r.replaceByRename("a: 3\n")
		r.updateSection()
		r.requireDone("a: 3\nsection:\n    key: value\n", 2)
	},
	"section update/replaced file/between read and rename": func(t *testing.T) {
		r := newRace(t)
		r.when(beforeRename, func() { r.replaceByRename("a: 3\n") })
		r.updateTold("a: 3\n")
		r.requireDone(updatedContent, 2, "a: 3\n")
	},
	"section update/replaced file/after the rename": func(t *testing.T) {
		r := newRace(t)
		r.when(afterRename, func() { r.replaceByRename("a: 3\n") })
		r.updateTold("")
		r.requireDone("a: 3\n", 2)
	},
	"section update/replaced file/after the comparison": func(t *testing.T) {
		r := newRace(t)
		r.when(afterCompare, func() { r.replaceByRename("a: 3\n") })
		r.updateTold("")
		r.requireDone("a: 3\n", 2)
	},
	"section update/edit through a file opened before/before the read": func(t *testing.T) {
		r := newRace(t)
		r.openedEditor("a: 3\n")()
		r.updateTold("a: 3\n")
		r.requireDone("a: 3\nsection:\n    key: value\n", 2, "a: 3\n")
	},
	"section update/edit through a file opened before/between read and rename": func(t *testing.T) {
		r := newRace(t)
		write := r.openedEditor("a: 3\n")
		r.when(beforeRename, write)
		r.updateTold("a: 3\n")
		r.requireDone(updatedContent, 2, "a: 3\n")
	},
	"section update/edit through a file opened before/after the rename": func(t *testing.T) {
		r := newRace(t)
		write := r.openedEditor("a: 3\n")
		r.when(afterRename, write)
		r.updateTold("a: 3\n")
		r.requireDone(updatedContent, 2, "a: 3\n")
	},
	"section update/edit through a file opened before/after the comparison": func(t *testing.T) {
		r := newRace(t)
		write := r.openedEditor("a: 3\n")
		r.when(afterCompare, write)
		r.updateTold("a: 3\n")
		r.requireDone(updatedContent, 2, "a: 3\n")
	},
	"section update/link to another file/before the read": func(t *testing.T) {
		r := newRace(t)
		r.linkToOther()()
		r.updateSection()
		requireFile(t, r.link, "a: 3\nsection:\n    key: value\n")
		requireFile(t, r.path, "a: 2\n")
	},
	"section update/link to another file/between read and rename": func(t *testing.T) {
		r := newRace(t)
		r.when(beforeRename, r.linkToOther())
		r.updateTold("")
		requireFile(t, r.link, "a: 3\n")
	},
	"section update/link to another file/after the rename": func(t *testing.T) {
		r := newRace(t)
		r.when(afterRename, r.linkToOther())
		r.updateTold("")
		requireFile(t, r.link, "a: 3\n")
	},
	"section update/access taken away/between read and rename": func(t *testing.T) {
		r := newRace(t)
		require.NoError(t, os.Chmod(r.path, 0o644))
		r.when(beforeRename, func() { require.NoError(t, os.Chmod(r.path, 0o600)) })
		r.updateTold("a: 2\n")
		r.requireDone(updatedContent, 2, "a: 2\n")
		info, err := os.Stat(r.path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	},
	"section update/second section update/before the read": func(t *testing.T) {
		r := newRace(t)
		r.updateSection()
		_, err := ApplySection(nil, "section", map[string]string{"other": "value"}, true)
		require.NoError(t, err)
		r.requireDone("a: 2\nsection:\n    key: value\n    other: value\n", 2)
	},
	"section update/second section update/between read and rename": func(t *testing.T) {
		r := newRace(t)
		wait := r.waiting(beforeRename, func() error {
			_, err := ApplySection(nil, "section", map[string]string{"other": "value"}, true)
			return err
		})
		r.updateSection()
		wait()
		r.requireDone("a: 2\nsection:\n    key: value\n    other: value\n", 2)
	},
	"section update/second section update/after the rename": func(t *testing.T) {
		r := newRace(t)
		wait := r.waiting(afterRename, func() error {
			_, err := ApplySection(nil, "section", map[string]string{"other": "value"}, true)
			return err
		})
		r.updateSection()
		wait()
		r.requireDone("a: 2\nsection:\n    key: value\n    other: value\n", 2)
	},
	"section update/rollback/before the read": func(t *testing.T) {
		r := newRace(t)
		r.rollback()
		r.updateSection()
		r.requireDone("a: 1\nsection:\n    key: value\n", 1, "a: 2\n")
	},
	"section update/rollback/between read and rename": func(t *testing.T) {
		r := newRace(t)
		wait := r.waiting(beforeRename, func() error {
			_, err := RollbackTo(r.store, r.snap, "other", nil)
			return err
		})
		r.updateSection()
		wait()
		r.requireDone("a: 1\n", 1, updatedContent)
	},
	"section update/rollback/after the rename": func(t *testing.T) {
		r := newRace(t)
		wait := r.waiting(afterRename, func() error {
			_, err := RollbackTo(r.store, r.snap, "other", nil)
			return err
		})
		r.updateSection()
		wait()
		r.requireDone("a: 1\n", 1, updatedContent)
	},
	"section update/reload/before the read": func(t *testing.T) {
		r := newRace(t)
		r.editInPlace("a: 3\n")
		r.reload()
		r.updateSection()
		r.requireDone("a: 3\nsection:\n    key: value\n", 3)
	},
	"section update/reload/between read and rename": func(t *testing.T) {
		r := newRace(t)
		wait := r.waiting(beforeRename, func() error {
			_, err := ReloadFromDisk(nil)
			return err
		})
		r.updateSection()
		wait()
		r.requireDone(updatedContent, 2)
		assert.Equal(t, "value", viper.GetString("section.key"))
	},
	"section update/reload/after the rename": func(t *testing.T) {
		r := newRace(t)
		wait := r.waiting(afterRename, func() error {
			_, err := ReloadFromDisk(nil)
			return err
		})
		r.updateSection()
		wait()
		r.requireDone(updatedContent, 2)
		assert.Equal(t, "value", viper.GetString("section.key"))
	},
	"section update/reader of live settings/before the read":                func(t *testing.T) { updateWithReader(t, "") },
	"section update/reader of live settings/between read and rename":        func(t *testing.T) { updateWithReader(t, beforeRename) },
	"section update/reader of live settings/after the rename":               func(t *testing.T) { updateWithReader(t, afterRename) },
	"section update/reader of live settings/while the settings are decoded": func(t *testing.T) { updateWithReader(t, duringDecode) },
}

func TestRollbackCases_Crash(t *testing.T) {
	for _, line := range crashCases {
		t.Run(line.name, func(t *testing.T) {
			run, ok := crashTests[line.name]
			require.True(t, ok, "the line has no test")
			run(t, line)
		})
	}
}

func TestRollbackCases_Race(t *testing.T) {
	for _, line := range raceCases {
		t.Run(line.name, func(t *testing.T) {
			run, ok := raceTests[line.name]
			require.True(t, ok, "the line has no test")
			run(t)
		})
	}
}

// A line without a test, a test without a line and a second line of the same
// name are errors of the table.
func TestRollbackCases_EachLineHasOneTest(t *testing.T) {
	var crashes, races []string
	for _, line := range crashCases {
		assert.NotEmpty(t, line.holds, line.name)
		crashes = append(crashes, line.name)
	}
	for _, line := range raceCases {
		assert.NotEmpty(t, line.holds, line.name)
		races = append(races, line.name)
	}
	var crashNames, raceNames []string
	for name := range crashTests {
		crashNames = append(crashNames, name)
	}
	for name := range raceTests {
		raceNames = append(raceNames, name)
	}
	assert.ElementsMatch(t, crashes, crashNames)
	assert.ElementsMatch(t, races, raceNames)
}

// The crash cases of an operation are all its steps, in their order, and the
// moment after it returned. A step added to an operation needs a line.
func TestRollbackCases_EachStepHasALine(t *testing.T) {
	for name, operation := range crashOperations {
		t.Run(name, func(t *testing.T) {
			d := newCrashDisk(t)
			run := operation(d)
			d.start()
			require.NoError(t, run())
			var lines []string
			for _, line := range crashCases {
				if line.operation == name {
					lines = append(lines, line.before)
				}
			}
			assert.Equal(t, append(slices.Clone(d.done), ""), lines)
		})
	}
}

// crashOperations holds the operations of the crash cases. Each prepares the
// disk and returns the operation to run.
var crashOperations = map[string]func(*crashDisk) func() error{
	"store": func(d *crashDisk) func() error {
		above := filepath.Join(d.root, "state")
		root := filepath.Join(above, "snapshots")
		d.names[d.root], d.names[above], d.names[root] = "root", "directory above", "store"
		return func() error {
			_, err := NewFileSnapshotStore(root)
			return err
		}
	},
	"rollback": rollbackOperation,
	"edited rollback": func(d *crashDisk) func() error {
		run := rollbackOperation(d)
		// The steps up to the exchange are those of the rollback.
		d.from = "access of displaced file"
		d.beforeExchange = func() {
			path := filepath.Join(d.root, "etc", "config.yaml")
			require.NoError(d.t, os.WriteFile(path, []byte("a: 3\n"), 0o600))
			// The editor syncs what it wrote.
			d.syncedFile(path)
		}
		return func() error {
			var changed ErrConfigFileChanged
			require.ErrorAs(d.t, run(), &changed)
			return nil
		}
	},
	"section update": sectionOperation,
	"edited section update": func(d *crashDisk) func() error {
		run := sectionOperation(d)
		d.from = "access of displaced file"
		d.beforeExchange = func() {
			path := filepath.Join(d.root, "etc", "config.yaml")
			require.NoError(d.t, os.WriteFile(path, []byte("a: 3\n"), 0o600))
			d.syncedFile(path)
		}
		return func() error {
			var changed ErrConfigFileChanged
			require.ErrorAs(d.t, run(), &changed)
			return nil
		}
	},
	"delete": func(d *crashDisk) func() error {
		root := filepath.Join(d.root, "snapshots")
		store, err := NewFileSnapshotStore(root)
		require.NoError(d.t, err)
		require.NoError(d.t, store.Put(&Snapshot{ID: "one", FileContent: []byte("a: 1\n")}))
		d.names[root], d.names[store.pathFor("one")] = "store", "snapshot"
		return func() error { return store.Delete("one") }
	},
	"put": func(d *crashDisk) func() error {
		root := filepath.Join(d.root, "snapshots")
		store, err := NewFileSnapshotStore(root)
		require.NoError(d.t, err)
		d.names[root] = "store"
		d.names[store.pathFor("one")] = "snapshot"
		return func() error { return store.Put(&Snapshot{ID: "one", FileContent: []byte("a: 1\n")}) }
	},
}

// rollbackOperation loads "a: 2" from a file and rolls it back to "a: 1".
func rollbackOperation(d *crashDisk) func() error {
	dir, root := filepath.Join(d.root, "etc"), filepath.Join(d.root, "snapshots")
	path := filepath.Join(dir, "config.yaml")
	require.NoError(d.t, os.Mkdir(dir, 0o700))
	require.NoError(d.t, os.WriteFile(path, []byte("a: 1\n"), 0o600))
	viper.Reset()
	d.t.Cleanup(viper.Reset)
	viper.SetConfigFile(path)
	require.NoError(d.t, ReadConfigFile())
	store, err := NewFileSnapshotStore(root)
	require.NoError(d.t, err)
	snap, err := CaptureCurrent(store, "manual", "tester")
	require.NoError(d.t, err)
	require.NoError(d.t, os.WriteFile(path, []byte("a: 2\n"), 0o600))
	require.NoError(d.t, ReadConfigFile())
	origTime := rollbackTime
	d.t.Cleanup(func() { rollbackTime = origTime })
	rollbackTime = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	aside := path + ".rolled-back-20260102T030405Z"
	d.names[dir], d.names[root], d.names[path] = "directory", "store", "file"
	d.names[aside], d.names[aside+"-2"] = "copy", "replacement"
	return func() error {
		_, err := RollbackTo(store, snap.ID, "tester", nil)
		return err
	}
}

// updatedContent is "a: 2" after the section update of the cases.
const updatedContent = "a: 2\nsection:\n    key: value\n"

// sectionOperation loads "a: 2" from a file and persists an update of a section.
func sectionOperation(d *crashDisk) func() error {
	rollbackOperation(d)
	path := filepath.Join(d.root, "etc", "config.yaml")
	d.names[path+".replaced-20260102T030405Z"] = "replacement"
	return func() error {
		_, err := ApplySection(nil, "section", map[string]string{"key": "value"}, true)
		return err
	}
}

// sectionCrash checks the file after the process ended and after the power was
// lost.
func sectionCrash(afterExit, afterPowerLoss string) func(*testing.T, crashCase) {
	return func(t *testing.T, line crashCase) {
		d := crash(t, line)
		requireFile(t, filepath.Join(d.exited(), "etc", "config.yaml"), afterExit)
		requireFile(t, filepath.Join(d.powerLost(), "etc", "config.yaml"), afterPowerLoss)
	}
}

func editedSectionCrash(t *testing.T, line crashCase) {
	d := crash(t, line)
	for _, state := range []string{d.exited(), d.powerLost()} {
		content, err := os.ReadFile(filepath.Join(state, "etc", "config.yaml"))
		require.NoError(t, err)
		assert.Contains(t, []string{updatedContent, "a: 3\n"}, string(content))
		assert.Contains(t, append(besideFile(t, state), string(content)), "a: 3\n")
	}
}

// rollbackCrash checks the file after the process ended and after the power was
// lost. Once the file is the new one, the old content has a name beside it and
// is in the undo snapshot.
func rollbackCrash(afterExit, afterPowerLoss string) func(*testing.T, crashCase) {
	return func(t *testing.T, line crashCase) {
		d := crash(t, line)
		for state, want := range map[string]string{d.exited(): afterExit, d.powerLost(): afterPowerLoss} {
			requireFile(t, filepath.Join(state, "etc", "config.yaml"), want)
			if want == "a: 2\n" {
				continue
			}
			assert.Contains(t, besideFile(t, state), "a: 2\n")
			requireUndo(t, state)
		}
	}
}

func editedRollbackCrash(t *testing.T, line crashCase) {
	d := crash(t, line)
	for _, state := range []string{d.exited(), d.powerLost()} {
		content, err := os.ReadFile(filepath.Join(state, "etc", "config.yaml"))
		require.NoError(t, err)
		named := append(besideFile(t, state), string(content))
		assert.Contains(t, named, "a: 2\n")
		assert.Contains(t, named, "a: 3\n")
		requireUndo(t, state)
	}
}

// besideFile returns the contents of the files beside the configuration file.
func besideFile(t *testing.T, state string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(state, "etc", "config.yaml.*"))
	require.NoError(t, err)
	var out []string
	for _, path := range paths {
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		out = append(out, string(content))
	}
	return out
}

// requireUndo fails when no snapshot holds the content that was running.
func requireUndo(t *testing.T, state string) {
	t.Helper()
	store, err := NewFileSnapshotStore(filepath.Join(state, "snapshots"))
	require.NoError(t, err)
	list, err := store.List(0)
	require.NoError(t, err)
	for _, s := range list {
		snap, err := store.Get(s.ID)
		require.NoError(t, err)
		if string(snap.FileContent) == "a: 2\n" {
			return
		}
	}
	t.Error("no undo snapshot")
}

// storeCrash checks that a snapshot put after the crash survives a loss of
// power, when the directory that an earlier start made is used.
func storeCrash(t *testing.T, line crashCase) {
	d := crash(t, line)
	d.stop, d.on = "", true
	store, err := NewFileSnapshotStore(filepath.Join(d.root, "state", "snapshots"))
	if line.told {
		// The directories stay without the help of another start.
		store, err = &FileSnapshotStore{root: filepath.Join(d.root, "state", "snapshots")}, nil
	}
	require.NoError(t, err)
	require.NoError(t, store.Put(&Snapshot{ID: "one", FileContent: []byte("a: 1\n")}))
	after, err := NewFileSnapshotStore(filepath.Join(d.powerLost(), "state", "snapshots"))
	require.NoError(t, err)
	snap, err := after.Get("one")
	require.NoError(t, err)
	assert.Equal(t, "a: 1\n", string(snap.FileContent))
}

// putCrash checks what a store finds after a crash of Put or Delete: the
// process ended, and the power was lost.
func putCrash(afterExit, afterPowerLoss bool) func(*testing.T, crashCase) {
	return func(t *testing.T, line crashCase) {
		d := crash(t, line)
		path := filepath.Join(d.root, "snapshots", "one.json")
		for state, want := range map[string]bool{d.exited(): afterExit, d.powerLost(): afterPowerLoss} {
			rel, err := filepath.Rel(d.root, path)
			require.NoError(t, err)
			_, err = os.Lstat(filepath.Join(state, rel))
			require.Equal(t, want, err == nil, "the snapshot is there")
			store, err := NewFileSnapshotStore(filepath.Dir(filepath.Join(state, rel)))
			require.NoError(t, err)
			if want {
				snap, err := store.Get("one")
				require.NoError(t, err)
				assert.Equal(t, "a: 1\n", string(snap.FileContent))
			}
			list, err := store.List(0)
			require.NoError(t, err)
			assert.Equal(t, want, len(list) == 1)
		}
	}
}

// crashDisk records what is on stable storage while an operation runs, and
// stops the operation before a step.
type crashDisk struct {
	t    *testing.T
	root string
	// names gives a path its name in a step.
	names map[string]string
	// newFile is the name of a file that has none in names.
	newFile string
	// stop is the step to stop before, done the steps before it. The steps
	// before from, when it is set, are those of another operation.
	stop string
	done []string
	from string
	// beforeExchange runs just before two files are exchanged.
	beforeExchange func()
	// synced is the content of each file at its last sync, entries the names
	// in each directory at its last sync.
	synced  []syncedFile
	entries map[string][]fs.FileInfo
	on      bool
}

type syncedFile struct {
	info    fs.FileInfo
	content []byte
}

// crashed is what stops an operation. No step after it runs, as the steps that
// clean up after a failure are not deferred.
type crashed struct{}

func newCrashDisk(t *testing.T) *crashDisk {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	d := &crashDisk{t: t, root: root, names: map[string]string{}, newFile: "new file", entries: map[string][]fs.FileInfo{}}
	d.replaceSteps()
	return d
}

// step runs one step, or stops the operation before it.
func (d *crashDisk) step(name string, run func() error) error {
	if !d.on {
		return run()
	}
	if d.from != "" && name != d.from {
		return run()
	}
	d.from = ""
	if slices.Contains(d.done, name) {
		name += " again"
	}
	if name == d.stop {
		panic(crashed{})
	}
	d.done = append(d.done, name)
	return run()
}

func (d *crashDisk) name(path string) string {
	if name, ok := d.names[path]; ok {
		return name
	}
	if filepath.Ext(path) == ".json" {
		return "snapshot"
	}
	return d.newFile
}

func (d *crashDisk) replaceSteps() {
	origSync, origClose, origRename, origSyncDir, origACL, origChown := syncFile, closeFile, renameFile, syncDir, setACL, chownFile
	origMake, origRemove, origExchange := makeDir, removeFile, exchangeFiles
	d.t.Cleanup(func() {
		syncFile, closeFile, renameFile, syncDir, setACL, chownFile = origSync, origClose, origRename, origSyncDir, origACL, origChown
		makeDir, removeFile, exchangeFiles = origMake, origRemove, origExchange
	})
	exchangeFiles = func(from, to string) error {
		return d.step("exchange with "+d.name(to), func() error {
			if d.beforeExchange != nil {
				d.beforeExchange()
			}
			d.names[from] = "displaced file"
			return origExchange(from, to)
		})
	}
	makeDir = func(dir string, perm os.FileMode) error {
		return d.step("make "+d.name(dir), func() error { return origMake(dir, perm) })
	}
	removeFile = func(path string) error {
		return d.step("remove "+d.name(path), func() error { return origRemove(path) })
	}
	setACL = func(f *os.File, acl []byte) error {
		return d.step("access of "+d.name(f.Name()), func() error { return origACL(f, acl) })
	}
	chownFile = func(f *os.File, uid, gid int) error {
		return d.step("owner of "+d.name(f.Name()), func() error { return origChown(f, uid, gid) })
	}
	syncFile = func(f *os.File) error {
		return d.step("sync "+d.name(f.Name()), func() error {
			d.syncedFile(f.Name())
			return origSync(f)
		})
	}
	closeFile = func(f *os.File) error {
		return d.step("close "+d.name(f.Name()), func() error { return origClose(f) })
	}
	renameFile = func(from, to string) error {
		return d.step("rename to "+d.name(to), func() error { return origRename(from, to) })
	}
	syncDir = func(dir string) error {
		if rel, err := filepath.Rel(d.root, dir); err != nil || strings.HasPrefix(rel, "..") {
			// A directory above those of the case.
			return origSyncDir(dir)
		}
		return d.step("sync "+d.name(dir), func() error {
			d.syncedDir(dir)
			return origSyncDir(dir)
		})
	}
}

func (d *crashDisk) syncedFile(path string) {
	info, err := os.Stat(path)
	require.NoError(d.t, err)
	content, err := os.ReadFile(path)
	require.NoError(d.t, err)
	d.synced = append(d.synced, syncedFile{info, content})
}

func (d *crashDisk) syncedDir(dir string) {
	entries, err := os.ReadDir(dir)
	require.NoError(d.t, err)
	infos := []fs.FileInfo{}
	for _, e := range entries {
		info, err := e.Info()
		require.NoError(d.t, err)
		infos = append(infos, info)
	}
	d.entries[dir] = infos
}

// start takes all that is on the disk now as being on stable storage.
func (d *crashDisk) start() {
	require.NoError(d.t, filepath.WalkDir(d.root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			d.syncedDir(path)
		} else if e.Type().IsRegular() {
			d.syncedFile(path)
		}
		return nil
	}))
	d.on = true
}

// crash runs the operation of a line up to its moment.
func crash(t *testing.T, line crashCase) *crashDisk {
	t.Helper()
	d := newCrashDisk(t)
	run := crashOperations[line.operation](d)
	d.start()
	d.stop = line.before
	d.stopIn(run, line.told)
	return d
}

// stopIn runs an operation that is to stop before d.stop, or to return when told
// is true.
func (d *crashDisk) stopIn(run func() error, told bool) {
	d.t.Helper()
	returned := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(crashed); !ok {
					panic(r)
				}
			}
		}()
		err := run()
		returned = true
		require.NoError(d.t, err)
	}()
	d.on = false
	require.Equal(d.t, told, returned, "the caller was told of success")
}

// exited returns a directory with what is on the disk when the process ends.
func (d *crashDisk) exited() string {
	d.t.Helper()
	state := filepath.Join(d.t.TempDir(), "exited")
	require.NoError(d.t, os.CopyFS(state, os.DirFS(d.root)))
	return state
}

// powerLost returns a directory with what is on stable storage and nothing
// else: a name from the last sync of its directory, a content from the last
// sync of its file. A file whose content was not synced is empty.
func (d *crashDisk) powerLost() string {
	d.t.Helper()
	state := filepath.Join(d.t.TempDir(), "power-lost")
	d.restore(d.root, state)
	return state
}

func (d *crashDisk) restore(dir, to string) {
	require.NoError(d.t, os.Mkdir(to, 0o700))
	for _, info := range d.entries[dir] {
		target := filepath.Join(to, info.Name())
		if info.IsDir() {
			d.restore(filepath.Join(dir, info.Name()), target)
			continue
		}
		var content []byte
		for _, f := range d.synced {
			if os.SameFile(f.info, info) {
				content = f.content
			}
		}
		require.NoError(d.t, os.WriteFile(target, content, 0o600))
	}
}

// race is a configuration file with "a: 2" loaded and a snapshot of "a: 1".
type race struct {
	t     *testing.T
	path  string
	store *FileSnapshotStore
	snap  string
	undo  string
	link  string
	// act runs at the moment at of the operation.
	at  string
	act func()
}

// The moments of an operation at which another writer or reader acts.
const (
	beforeRename = "between read and rename"
	afterRename  = "after the rename"
	afterCompare = "after the comparison"
	duringDecode = "while the settings are decoded"
)

func newRace(t *testing.T) *race {
	t.Helper()
	path, store, snap := rollbackAfterReload(t)
	r := &race{t: t, path: path, store: store, snap: snap.ID}
	origExchange, origSyncDir := exchangeFiles, syncDir
	t.Cleanup(func() { exchangeFiles, syncDir = origExchange, origSyncDir })
	exchanged := false
	exchangeFiles = func(from, to string) error {
		r.moment(beforeRename)
		err := origExchange(from, to)
		r.moment(afterRename)
		exchanged = true
		return err
	}
	syncDir = func(dir string) error {
		if exchanged {
			r.moment(afterCompare)
		}
		return origSyncDir(dir)
	}
	return r
}

// moment lets the other writer or reader act when its moment has come.
func (r *race) moment(now string) {
	if act := r.act; act != nil && now == r.at {
		r.act = nil
		act()
	}
}

// when lets act run once at a moment of the next operation.
func (r *race) when(moment string, act func()) { r.at, r.act = moment, act }

func (r *race) rollback() {
	r.t.Helper()
	undo, err := RollbackTo(r.store, r.snap, "tester", nil)
	require.NoError(r.t, err)
	r.undo = undo
}

// rollbackTold runs a rollback that is to report an edit, kept in a file of its
// own with the content saved, or, when saved is empty, in the configuration
// file.
func (r *race) rollbackTold(saved string) {
	r.t.Helper()
	undo, err := RollbackTo(r.store, r.snap, "tester", nil)
	assert.NotEmpty(r.t, undo)
	require.Nil(r.t, r.act, "the moment did not come")
	r.requireTold(err, saved)
}

// updateTold runs a section update that is to report an edit, as rollbackTold
// does for a rollback. The update runs all the same.
func (r *race) updateTold(saved string) {
	r.t.Helper()
	_, err := ApplySection(nil, "section", map[string]string{"key": "value"}, true)
	require.ErrorAs(r.t, err, new(ErrApplySectionFailed))
	require.Nil(r.t, r.act, "the moment did not come")
	r.requireTold(err, saved)
	assert.Equal(r.t, "value", viper.GetString("section.key"))
}

func (r *race) requireTold(err error, saved string) {
	r.t.Helper()
	var changed ErrConfigFileChanged
	require.ErrorAs(r.t, err, &changed)
	assert.Equal(r.t, r.path, changed.Path)
	assert.Contains(r.t, err.Error(), r.path)
	if saved == "" {
		assert.Empty(r.t, changed.SavedAs)
		return
	}
	requireFile(r.t, changed.SavedAs, saved)
	assert.Contains(r.t, err.Error(), changed.SavedAs)
}

// openedEditor opens the file for writing now and returns what writes content
// to it later.
func (r *race) openedEditor(content string) func() {
	f, err := os.OpenFile(r.path, os.O_WRONLY, 0)
	require.NoError(r.t, err)
	r.t.Cleanup(func() { f.Close() })
	return func() {
		_, err := f.WriteAt([]byte(content), 0)
		require.NoError(r.t, err)
	}
}

// linkToOther makes the active configuration file a symbolic link to the file,
// and returns what makes the link name another one, with "a: 3".
func (r *race) linkToOther() func() {
	dir := r.t.TempDir()
	r.link = filepath.Join(dir, "config.yaml")
	other := filepath.Join(dir, "release-2.yaml")
	require.NoError(r.t, os.WriteFile(other, []byte("a: 3\n"), 0o600))
	require.NoError(r.t, os.Symlink(r.path, r.link))
	viper.SetConfigFile(r.link)
	require.NoError(r.t, ReadConfigFile())
	snap, err := captureWith(r.store, "manual", "tester", []byte("a: 1\n"))
	require.NoError(r.t, err)
	r.snap = snap.ID
	return func() {
		next := filepath.Join(dir, "next")
		require.NoError(r.t, os.Symlink(other, next))
		require.NoError(r.t, os.Rename(next, r.link))
	}
}

func (r *race) editInPlace(content string) {
	require.NoError(r.t, os.WriteFile(r.path, []byte(content), 0o600))
}

// replaceByRename replaces the file as an editor or a deployment does.
func (r *race) replaceByRename(content string) {
	from := filepath.Join(r.t.TempDir(), "edited.yaml")
	require.NoError(r.t, os.WriteFile(from, []byte(content), 0o600))
	require.NoError(r.t, os.Rename(from, r.path))
}

func (r *race) updateSection() {
	_, err := ApplySection(nil, "section", map[string]string{"key": "value"}, true)
	require.NoError(r.t, err)
}

func (r *race) reload() {
	_, err := ReloadFromDisk(nil)
	require.NoError(r.t, err)
}

func (r *race) putAgain(content string) {
	require.NoError(r.t, r.store.Put(&Snapshot{ID: r.snap, CreatedAt: time.Now(), SourcePath: r.path, FileContent: []byte(content)}))
}

func (r *race) putSeven() { r.putAgain("a: 7\n") }

func (r *race) deleteSnapshot() { require.NoError(r.t, r.store.Delete(r.snap)) }

// copies returns the content of each file beside the configuration file, in
// the order of the contents.
func (r *race) copies() []string {
	r.t.Helper()
	entries, err := os.ReadDir(filepath.Dir(r.path))
	require.NoError(r.t, err)
	var out []string
	for _, e := range entries {
		if e.Name() == filepath.Base(r.path) {
			continue
		}
		require.True(r.t, strings.HasPrefix(e.Name(), filepath.Base(r.path)+"."), "%s is no copy", e.Name())
		content, err := os.ReadFile(filepath.Join(filepath.Dir(r.path), e.Name()))
		require.NoError(r.t, err)
		out = append(out, string(content))
	}
	slices.Sort(out)
	return out
}

// requireDone checks the file, the live value of a and the contents of the
// copies.
func (r *race) requireDone(file string, live int, copies ...string) {
	r.t.Helper()
	requireFile(r.t, r.path, file)
	assert.Equal(r.t, live, viper.GetInt("a"))
	assert.Equal(r.t, copies, r.copies())
}

// waiting runs act in the background at the moment and checks that the
// operation keeps it out. The function it returns waits for act to end.
func (r *race) waiting(moment string, act func() error) func() {
	done := make(chan error, 1)
	r.when(moment, func() {
		if configFileMu.TryLock() {
			configFileMu.Unlock()
			r.t.Error("the operation does not hold the lock of the configuration file")
		}
		go func() { done <- act() }()
	})
	return func() {
		r.t.Helper()
		require.Nil(r.t, r.act, "the moment did not come")
		require.NoError(r.t, <-done)
	}
}

func raceSecondRollback(t *testing.T, moment string) {
	r := newRace(t)
	wait := r.waiting(moment, func() error {
		_, err := RollbackTo(r.store, r.snap, "other", nil)
		return err
	})
	r.rollback()
	wait()
	r.requireDone("a: 1\n", 1, "a: 1\n", "a: 2\n")
}

func raceSectionUpdate(t *testing.T, moment string) {
	r := newRace(t)
	wait := r.waiting(moment, func() error {
		_, err := ApplySection(nil, "section", map[string]string{"key": "value"}, true)
		return err
	})
	r.rollback()
	wait()
	r.requireDone("a: 1\nsection:\n    key: value\n", 1, "a: 2\n")
	assert.Equal(t, "value", viper.GetString("section.key"))
}

func raceReload(t *testing.T, moment string) {
	r := newRace(t)
	wait := r.waiting(moment, func() error {
		_, err := ReloadFromDisk(nil)
		return err
	})
	r.rollback()
	wait()
	r.requireDone("a: 1\n", 1, "a: 2\n")
}

// raceWithSnapshot lets another caller of the store write or delete the
// snapshot while it is being restored.
func raceWithSnapshot(t *testing.T, moment string, act func(*race)) {
	r := newRace(t)
	r.when(moment, func() { act(r) })
	r.rollback()
	require.Nil(t, r.act, "the moment did not come")
	r.requireDone("a: 1\n", 1, "a: 2\n")
}

// liveSettings is a running configuration.
type liveSettings struct {
	A       int `mapstructure:"a"`
	Section struct {
		Key watchedText `mapstructure:"key"`
	} `mapstructure:"section"`
}

// watchedText is a setting that tells when it is decoded into settings that no
// reader may see.
type watchedText string

var onLiveDecode func()

func (w *watchedText) UnmarshalText(text []byte) error {
	*w = watchedText(text)
	if onLiveDecode == nil {
		return nil
	}
	if liveMu.TryRLock() {
		liveMu.RUnlock()
		return nil
	}
	onLiveDecode()
	return nil
}

// withReader loads live from the file, lets a reader read it at the moment of
// operate, where "" is the moment before it, and returns what the reader had.
func (r *race) withReader(moment string, live *liveSettings, operate func()) liveSettings {
	r.t.Helper()
	_, err := ReloadFromDisk(live)
	require.NoError(r.t, err)
	r.t.Cleanup(func() { onLiveDecode = nil })

	var had liveSettings
	read := func() { ReadLive(func() { had = *live }) }
	done := make(chan struct{})
	switch moment {
	case "":
		read()
		close(done)
	case duringDecode:
		r.when(moment, func() {
			go func() {
				defer close(done)
				read()
			}()
		})
		onLiveDecode = func() { r.moment(duringDecode) }
	default:
		r.when(moment, func() {
			read()
			close(done)
		})
	}
	operate()
	require.Nil(r.t, r.act, "the moment did not come")
	<-done
	return had
}

func rollbackWithReader(t *testing.T, moment string) {
	r := newRace(t)
	restored := "a: 1\nsection:\n    key: value\n"
	r.putAgain(restored)
	var live liveSettings
	had := r.withReader(moment, &live, func() {
		_, err := RollbackTo(r.store, r.snap, "tester", &live)
		require.NoError(t, err)
	})
	requireReader(t, moment, had, live, 1)
	r.requireDone(restored, 1, "a: 2\n")
}

func updateWithReader(t *testing.T, moment string) {
	r := newRace(t)
	var live liveSettings
	had := r.withReader(moment, &live, func() {
		_, err := ApplySection(&live, "section", map[string]string{"key": "value"}, true)
		require.NoError(t, err)
	})
	requireReader(t, moment, had, live, 2)
	r.requireDone(updatedContent, 2)
}

// requireReader checks that the operation set a and section.key in live, and
// that the reader had all the settings of before it or, when it read while they
// were decoded, all those of after it.
func requireReader(t *testing.T, moment string, had, live liveSettings, a int) {
	t.Helper()
	after := liveSettings{A: a}
	after.Section.Key = "value"
	assert.Equal(t, after, live)
	if moment == duringDecode {
		assert.Equal(t, after, had)
		return
	}
	assert.Equal(t, liveSettings{A: 2}, had)
}
