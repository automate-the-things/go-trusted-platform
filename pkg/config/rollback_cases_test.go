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
}

var crashTests = map[string]func(*testing.T, crashCase){
	"store/nothing made":                           storeCrash,
	"store/first level made":                       storeCrash,
	"store/directories made":                       storeCrash,
	"store/store directory synced into its parent": storeCrash,
	"store/returned":                               storeCrash,
	"put/file made":                                putCrash(false, false),
	"put/file written":                             putCrash(false, false),
	"put/file synced":                              putCrash(false, false),
	"put/file closed":                              putCrash(false, false),
	"put/file renamed":                             putCrash(true, false),
	"put/returned":                                 putCrash(true, true),
	"delete/nothing done":                          putCrash(true, true),
	"delete/file removed":                          putCrash(false, true),
	"delete/returned":                              putCrash(false, false),
}

// raceCase is another writer or reader at a moment of an operation.
type raceCase struct {
	name  string
	holds string
}

var raceCases = []raceCase{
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
	{"rollback/put of the snapshot/before the read", "the content put last is restored"},
	{"rollback/put of the snapshot/between read and rename", "the content read is restored whole"},
	{"rollback/put of the snapshot/after the rename", "the content read is restored whole"},
	{"rollback/delete of the snapshot/before the read", "the rollback is refused and the file stays"},
	{"rollback/delete of the snapshot/between read and rename", "the content read is restored"},
	{"rollback/delete of the snapshot/after the rename", "the content read is restored"},
}

var raceTests = map[string]func(*testing.T){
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
	"rollback/reload/between read and rename": func(t *testing.T) { raceReload(t, beforeRename) },
	"rollback/reload/after the rename":        func(t *testing.T) { raceReload(t, afterRename) },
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
	// stop is the step to stop before, done the steps before it.
	stop string
	done []string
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
	return d.newFile
}

func (d *crashDisk) replaceSteps() {
	origSync, origClose, origRename, origSyncDir, origACL, origChown := syncFile, closeFile, renameFile, syncDir, setACL, chownFile
	origMake, origRemove := makeDir, removeFile
	d.t.Cleanup(func() {
		syncFile, closeFile, renameFile, syncDir, setACL, chownFile = origSync, origClose, origRename, origSyncDir, origACL, origChown
		makeDir, removeFile = origMake, origRemove
	})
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
	// at is called at a moment of the rollback with its name.
	at func(moment string)
}

// The moments of an operation at which another writer or reader acts.
const (
	beforeRename = "between read and rename"
	afterRename  = "after the rename"
)

func newRace(t *testing.T) *race {
	t.Helper()
	path, store, snap := rollbackAfterReload(t)
	r := &race{t: t, path: path, store: store, snap: snap.ID}
	origRename := renameFile
	t.Cleanup(func() { renameFile = origRename })
	renameFile = func(from, to string) error {
		return r.moments(to, func() error { return origRename(from, to) })
	}
	return r
}

// moments calls r.at before and after a step that puts a new file at the path
// of the configuration file.
func (r *race) moments(to string, run func() error) error {
	if r.at == nil || to != r.path {
		return run()
	}
	at := r.at
	r.at = nil
	at(beforeRename)
	err := run()
	at(afterRename)
	return err
}

// when lets act run once at a moment of the next operation.
func (r *race) when(moment string, act func()) {
	r.at = func(now string) {
		if now == moment {
			act()
		}
	}
}

func (r *race) rollback() {
	r.t.Helper()
	undo, err := RollbackTo(r.store, r.snap, "tester", nil)
	require.NoError(r.t, err)
	r.undo = undo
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
		require.Nil(r.t, r.at, "the moment did not come")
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
	require.Nil(t, r.at, "the moment did not come")
	r.requireDone("a: 1\n", 1, "a: 2\n")
}
