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
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func newTestStore(t *testing.T) *FileSnapshotStore {
	t.Helper()
	store, err := NewFileSnapshotStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileSnapshotStore: %v", err)
	}
	return store
}

func TestFileSnapshotStore_PutGet(t *testing.T) {
	store := newTestStore(t)
	snap := &Snapshot{
		ID:     "abc",
		Reason: "test",
		Tree:   map[string]interface{}{"a": 1, "b": "two"},
	}
	if err := store.Put(snap); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := store.Get("abc")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Reason != "test" {
		t.Errorf("Reason = %q", got.Reason)
	}
	if v, _ := got.Tree["a"].(float64); v != 1 {
		t.Errorf("Tree[a] = %v", got.Tree["a"])
	}
}

func TestFileSnapshotStore_GetMissing(t *testing.T) {
	store := newTestStore(t)
	_, err := store.Get("nope")
	if err == nil {
		t.Fatal("expected ErrSnapshotNotFound")
	}
	var notFound ErrSnapshotNotFound
	if !errors.As(err, &notFound) {
		t.Errorf("expected ErrSnapshotNotFound, got %T", err)
	}
}

func TestFileSnapshotStore_List(t *testing.T) {
	store := newTestStore(t)
	for _, id := range []string{"a", "b", "c"} {
		if err := store.Put(&Snapshot{ID: id, Tree: map[string]interface{}{}}); err != nil {
			t.Fatalf("Put %s: %v", id, err)
		}
	}
	got, err := store.List(0)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 summaries, got %d", len(got))
	}
}

func TestCaptureCurrent(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(bytes.NewReader([]byte("a: 1\nb: two\n"))); err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "manual", "tester")
	if err != nil {
		t.Fatalf("CaptureCurrent: %v", err)
	}
	if snap.Reason != "manual" || snap.Actor != "tester" {
		t.Errorf("metadata mismatch: %+v", snap)
	}
	if snap.Tree["a"] != 1 {
		t.Errorf("tree did not capture viper: %+v", snap.Tree)
	}
	got, _ := store.Get(snap.ID)
	if got == nil || got.ID != snap.ID {
		t.Errorf("snapshot did not persist")
	}
}

func TestRollbackTo(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	// Set up an active config file the rollback can rewrite.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	original := []byte("a: 1\n")
	if err := os.WriteFile(cfgPath, original, 0o600); err != nil {
		t.Fatalf("write original: %v", err)
	}
	viper.SetConfigFile(cfgPath)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatalf("ReadInConfig: %v", err)
	}

	store := newTestStore(t)
	snap, err := CaptureCurrent(store, "before-change", "")
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}

	// Now mutate the live config file and reload.
	mutated := []byte("a: 2\n")
	if err := os.WriteFile(cfgPath, mutated, 0o600); err != nil {
		t.Fatalf("write mutated: %v", err)
	}
	if _, err := ReloadFromDisk(nil); err != nil {
		t.Fatalf("Reload mutated: %v", err)
	}
	if viper.GetInt("a") != 2 {
		t.Fatalf("post-mutation expected a=2, got %d", viper.GetInt("a"))
	}

	// Rollback should restore a=1.
	preID, err := RollbackTo(store, snap.ID, "tester", nil)
	if err != nil {
		t.Fatalf("RollbackTo: %v", err)
	}
	if preID == "" {
		t.Error("RollbackTo should return a pre-rollback snapshot ID")
	}
	if viper.GetInt("a") != 1 {
		t.Errorf("post-rollback expected a=1, got %d", viper.GetInt("a"))
	}
	// Backup file should exist.
	entries, _ := os.ReadDir(dir)
	hasBackup := false
	for _, e := range entries {
		if e.Name() != "config.yaml" {
			hasBackup = true
			break
		}
	}
	if !hasBackup {
		t.Error("expected a .rolled-back-<ts> backup of the mutated config")
	}
}

func TestReloadFromDiskWithSnapshot(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("a: 1\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	viper.SetConfigFile(cfgPath)
	if err := ReadConfigFile(); err != nil {
		t.Fatalf("ReadConfigFile: %v", err)
	}
	store := newTestStore(t)
	sections, snapID, snapErr, reloadErr := ReloadFromDiskWithSnapshot(store, nil, "tester")
	if reloadErr != nil {
		t.Fatalf("reload: %v", reloadErr)
	}
	if snapErr != nil {
		t.Errorf("snap err: %v", snapErr)
	}
	if snapID == "" {
		t.Error("expected snapshot id")
	}
	if len(sections) != 1 || sections[0] != "a" {
		t.Errorf("sections = %v", sections)
	}
}

func TestCov964NewFileSnapshotStoreEmptyRoot(t *testing.T) {
	store, err := NewFileSnapshotStore("")
	if store != nil {
		t.Fatalf("store = %v, want nil", store)
	}
	var cfgErr ErrInvalidSnapshotConfig
	if !errors.As(err, &cfgErr) || cfgErr.Field != "root" {
		t.Fatalf("err = %v, want ErrInvalidSnapshotConfig on root", err)
	}
}

func TestCov964NewFileSnapshotStoreRootIsFile(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileSnapshotStore(dir)
	if err != nil {
		t.Fatalf("NewFileSnapshotStore: %v", err)
	}
	if err := store.Put(&Snapshot{ID: "file"}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	// A root below a regular file cannot be created.
	_, err = NewFileSnapshotStore(filepath.Join(store.pathFor("file"), "sub"))
	var wrapped *WrappedError
	if !errors.As(err, &wrapped) {
		t.Fatalf("err = %v, want *WrappedError", err)
	}
}

func TestCov964PutRejectsMissingID(t *testing.T) {
	store, err := NewFileSnapshotStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileSnapshotStore: %v", err)
	}
	for name, snap := range map[string]*Snapshot{"nil": nil, "empty id": {}} {
		t.Run(name, func(t *testing.T) {
			var cfgErr ErrInvalidSnapshotConfig
			if err := store.Put(snap); !errors.As(err, &cfgErr) || cfgErr.Field != "snapshot.id" {
				t.Fatalf("Put = %v, want ErrInvalidSnapshotConfig on snapshot.id", err)
			}
		})
	}
}

func TestCov964DeleteExistingThenMissing(t *testing.T) {
	store, err := NewFileSnapshotStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileSnapshotStore: %v", err)
	}
	if err := store.Put(&Snapshot{ID: "snap-1"}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := store.Delete("snap-1"); err != nil {
		t.Fatalf("Delete existing: %v", err)
	}
	var notFound ErrSnapshotNotFound
	if _, err := store.Get("snap-1"); !errors.As(err, &notFound) {
		t.Fatalf("Get after Delete = %v, want ErrSnapshotNotFound", err)
	}
	err = store.Delete("snap-1")
	if !errors.As(err, &notFound) || notFound.ID != "snap-1" {
		t.Fatalf("Delete missing = %v, want ErrSnapshotNotFound{snap-1}", err)
	}
}

// fileSteps records the steps of writing files, and makes the one called fail
// fail from its failAt-th call on.
type fileSteps struct {
	done   []string
	fail   string
	failAt int
}

var errFileStep = errors.New("the step fails")

// recordFileSteps replaces the steps for the length of the test.
func recordFileSteps(t *testing.T) *fileSteps {
	t.Helper()
	r := &fileSteps{failAt: 1}
	origSync, origClose, origRename, origSyncDir := syncFile, closeFile, renameFile, syncDir
	origExchange := exchangeFiles
	t.Cleanup(func() {
		syncFile, closeFile, renameFile, syncDir = origSync, origClose, origRename, origSyncDir
		exchangeFiles = origExchange
	})
	step := func(name, arg string, run func() error) error {
		r.done = append(r.done, name+" "+arg)
		if name == r.fail {
			if r.failAt--; r.failAt <= 0 {
				return errFileStep
			}
		}
		return run()
	}
	kind := func(path string) string {
		if filepath.Ext(path) == ".tmp" {
			return "temporary file"
		}
		return path
	}
	syncFile = func(f *os.File) error {
		return step("sync", kind(f.Name()), func() error { return origSync(f) })
	}
	closeFile = func(f *os.File) error {
		// A file whose close fails is closed all the same.
		err := origClose(f)
		return step("close", kind(f.Name()), func() error { return err })
	}
	renameFile = func(from, to string) error {
		return step("rename", to, func() error { return origRename(from, to) })
	}
	exchangeFiles = func(from, to string) error {
		return step("rename", to, func() error { return origExchange(from, to) })
	}
	syncDir = func(dir string) error {
		return step("sync directory", dir, func() error { return origSyncDir(dir) })
	}
	return r
}

// requireNoTemporaryFile fails when dir holds a file that a write left over.
func requireNoTemporaryFile(t *testing.T, dir string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, "*.tmp"))
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	hidden, err := filepath.Glob(filepath.Join(dir, ".*.tmp"))
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	if left = append(left, hidden...); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// Put reports success only after the file and its name are on stable storage.
func TestFileSnapshotStore_PutSyncsBeforeItReturns(t *testing.T) {
	store := newTestStore(t)
	steps := recordFileSteps(t)
	if err := store.Put(&Snapshot{ID: "abc"}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	want := []string{
		"sync temporary file",
		"close temporary file",
		"rename " + store.pathFor("abc"),
		"sync directory " + store.root,
	}
	if !slices.Equal(steps.done, want) {
		t.Errorf("steps = %q, want %q", steps.done, want)
	}
}

// A store whose directories cannot be made durable is not opened, and the
// directories it made are removed, so a later start makes them again.
func TestNewFileSnapshotStore_StopsWhenADirectoryCannotBeSynced(t *testing.T) {
	root := t.TempDir()
	steps := recordFileSteps(t)
	steps.fail, steps.failAt = "sync directory", 2
	_, err := NewFileSnapshotStore(filepath.Join(root, "state", "snapshots"))
	var wrapped *WrappedError
	if !errors.As(err, &wrapped) || !errors.Is(err, errFileStep) {
		t.Fatalf("NewFileSnapshotStore = %v, want *WrappedError of the failed sync", err)
	}
	if _, err := os.Stat(filepath.Join(root, "state")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Stat = %v, want the directory removed", err)
	}
}

// A path that leads through a symbolic link and ".." names the directory the
// system finds there, and the names synced are those on the way to it.
func TestNewFileSnapshotStore_FollowsALinkBeforeDotDot(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "data", "volume"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "data", "volume"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	steps := recordFileSteps(t)
	if _, err := NewFileSnapshotStore(filepath.Join(root, "link") + "/../snapshots"); err != nil {
		t.Fatalf("NewFileSnapshotStore: %v", err)
	}
	if info, err := os.Stat(filepath.Join(root, "data", "snapshots")); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("Stat = %v, %v, want a directory of mode 0700", info, err)
	}
	want := []string{"sync directory " + filepath.Join(root, "data"), "sync directory " + root}
	if len(steps.done) < 2 || !slices.Equal(steps.done[:2], want) {
		t.Errorf("steps = %q, want %q first", steps.done, want)
	}
}

func TestFileSnapshotStore_PutReturnsEachFailure(t *testing.T) {
	for _, name := range []string{"sync", "close", "rename", "sync directory"} {
		t.Run(name, func(t *testing.T) {
			store := newTestStore(t)
			steps := recordFileSteps(t)
			steps.fail = name
			if err := store.Put(&Snapshot{ID: "abc"}); !errors.Is(err, errFileStep) {
				t.Errorf("Put = %v, want the failure of the step", err)
			}
			if last := steps.done[len(steps.done)-1]; name != "sync" && !strings.HasPrefix(last, name) {
				t.Errorf("the last step is %q, want none after %q", last, name)
			}
			requireNoTemporaryFile(t, store.root)
		})
	}
	t.Run("create", func(t *testing.T) {
		store := newTestStore(t)
		if err := os.Remove(store.root); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if err := store.Put(&Snapshot{ID: "abc"}); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Put = %v, want os.ErrNotExist", err)
		}
	})
}
