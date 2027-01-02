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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/viper"
	"golang.org/x/sys/unix"
)

// Snapshot captures the full merged Viper configuration at a point in
// time so an operator can roll back a reload that misbehaved.
//
// The Tree is the raw (non-redacted) Viper.AllSettings. Snapshots are
// stored on the LUKS-encrypted data volume alongside the rest of
// platform state; the on-disk file is mode 0600. Operators that need
// to share a snapshot off-host should use the redacted GetConfig REST
// surface, not the raw snapshot file.
//
// Reason records why the snapshot was taken: "pre-reload" for the
// automatic snapshot the daemon writes before applying a reload, or
// a free-form string supplied by an explicit /snapshots POST.
type Snapshot struct {
	ID         string                 `json:"id"`
	CreatedAt  time.Time              `json:"created_at"`
	Reason     string                 `json:"reason,omitempty"`
	Actor      string                 `json:"actor,omitempty"`
	SourcePath string                 `json:"source_path,omitempty"`
	Tree       map[string]interface{} `json:"tree"`
	// FileContent is the content of the configuration file at SourcePath
	// that a rollback restores; nil when none was recorded. It can state
	// secrets, so it is not part of the JSON or YAML form of a snapshot: a
	// store keeps it apart, as FileSnapshotStore does.
	FileContent []byte `json:"-" yaml:"-"`
}

// SnapshotSummary is the listing shape (no Tree). Returned by
// ListSnapshots so callers can show a history without paying the
// cost of streaming every snapshot's full body.
type SnapshotSummary struct {
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	Reason     string    `json:"reason,omitempty"`
	Actor      string    `json:"actor,omitempty"`
	SourcePath string    `json:"source_path,omitempty"`
	SizeBytes  int64     `json:"size_bytes"`
}

// SnapshotStore persists Snapshot records. The default implementation
// is file-backed (one JSON file per snapshot under <root>/); a
// cluster-replicated implementation can land later by satisfying this
// interface against pkg/storage/quicbaas.
type SnapshotStore interface {
	Put(s *Snapshot) error
	Get(id string) (*Snapshot, error)
	List(limit int) ([]SnapshotSummary, error)
	Delete(id string) error
}

// FileSnapshotStore is the default SnapshotStore implementation.
// Snapshots live as JSON files under root; the basename is the
// snapshot ID with a .json suffix.
type FileSnapshotStore struct {
	root string
	mu   sync.Mutex
}

// NewFileSnapshotStore prepares the snapshot directory and returns a
// ready store.
func NewFileSnapshotStore(root string) (*FileSnapshotStore, error) {
	if root == "" {
		return nil, ErrInvalidSnapshotConfig{Field: "root", Reason: "cannot be empty"}
	}
	if err := makeDirectory(root); err != nil {
		return nil, &WrappedError{Msg: fmt.Sprintf("config: mkdir snapshots %s", root), Err: err}
	}
	// The paths of the snapshots are joined and cleaned, which changes the
	// directory when ".." comes after a symbolic link, so the links go first.
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, &WrappedError{Msg: fmt.Sprintf("config: resolve snapshots %s", root), Err: err}
	}
	return &FileSnapshotStore{root: resolved}, nil
}

// makeDir makes one directory; a test replaces it to record it.
var makeDir = os.Mkdir

// makeDirectory makes the directory dir and the missing ones above it, with
// mode 0700. When it returns nil, the name of each directory on the way to dir
// is on stable storage, so what is later written and synced below dir cannot
// be lost with one of them.
//
// It syncs the directories above an existing one too: an earlier start can
// have made it and ended before the sync. One that this process can neither
// sync nor write to is left out, as it cannot have made a name there. When the
// sync fails, the directories made here are removed again.
func makeDirectory(dir string) error {
	var missing []string
	for p := dir; ; p = pathAbove(p) {
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() {
			return &os.PathError{Op: "mkdir", Path: p, Err: syscall.ENOTDIR}
		}
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, p)
	}
	var made []string
	for i := len(missing) - 1; i >= 0; i-- {
		err := makeDir(missing[i], 0o700)
		if err == nil {
			made = append(made, missing[i])
			continue
		}
		// Another process can have made it meanwhile.
		if info, serr := os.Stat(missing[i]); serr != nil || !info.IsDir() {
			return errors.Join(err, removeDirectories(made))
		}
	}
	err := syncNames(dir, len(missing))
	if err != nil {
		return errors.Join(err, removeDirectories(made))
	}
	return nil
}

// syncNames syncs the directories that hold the names on the way to dir, the
// nearest first. It fails when one of the first required ones, or one that this
// process can write to, cannot be synced.
func syncNames(dir string, required int) error {
	// The names are those of the directories themselves, not of the symbolic
	// links that lead to them.
	p, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	if p, err = filepath.Abs(p); err != nil {
		return err
	}
	for n := 0; p != filepath.Dir(p); n++ {
		p = filepath.Dir(p)
		err := syncDir(p)
		if err != nil && (n < required || unix.Access(p, unix.W_OK) == nil) {
			return err
		}
	}
	return nil
}

// pathAbove is path without its last element. Unlike filepath.Dir it does not
// clean the path, which would name another directory when a symbolic link comes
// before "..".
func pathAbove(path string) string {
	path = strings.TrimRight(path, "/")
	last := strings.LastIndexByte(path, '/')
	if last < 0 {
		return "."
	}
	if path = strings.TrimRight(path[:last], "/"); path == "" {
		return "/"
	}
	return path
}

// removeDirectories removes the directories, the last one first.
func removeDirectories(dirs []string) error {
	var errs []error
	for i := len(dirs) - 1; i >= 0; i-- {
		errs = append(errs, os.Remove(dirs[i]))
	}
	return errors.Join(errs...)
}

// storedSnapshot is the document FileSnapshotStore writes: the snapshot and
// the content of the configuration file, which the JSON form of a Snapshot
// leaves out. file_content is null when the snapshot records none, and an
// empty string for an empty file.
type storedSnapshot struct {
	*Snapshot
	FileContent []byte `json:"file_content"`
}

func (s *FileSnapshotStore) pathFor(id string) string {
	return filepath.Join(s.root, id+".json")
}

// Put writes a snapshot to disk atomically (temp-file + rename). It returns
// nil only when the snapshot is on stable storage.
func (s *FileSnapshotStore) Put(snap *Snapshot) error {
	if snap == nil || snap.ID == "" {
		return ErrInvalidSnapshotConfig{Field: "snapshot.id", Reason: "cannot be empty"}
	}
	body, err := json.MarshalIndent(storedSnapshot{Snapshot: snap, FileContent: snap.FileContent}, "", "  ")
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeFile(s.pathFor(snap.ID), body, nil)
}

// Get loads a snapshot by ID. Missing returns ErrSnapshotNotFound.
func (s *FileSnapshotStore) Get(id string) (*Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.pathFor(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrSnapshotNotFound{ID: id}
		}
		return nil, err
	}
	stored := storedSnapshot{Snapshot: &Snapshot{}}
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, &WrappedError{Msg: fmt.Sprintf("config: decode snapshot %s", id), Err: err}
	}
	stored.Snapshot.FileContent = stored.FileContent
	return stored.Snapshot, nil
}

// List enumerates snapshots newest-first. limit<=0 returns all.
func (s *FileSnapshotStore) List(limit int) ([]SnapshotSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]SnapshotSummary, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(s.root, e.Name())
		info, err := e.Info()
		if err != nil {
			continue
		}
		// Read just the header fields to keep List cheap even when
		// individual snapshots are large.
		summary, err := readSummary(path, info.Size())
		if err != nil {
			continue
		}
		out = append(out, summary)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// readSummary parses the JSON envelope header without touching the
// full Tree payload. We rely on the field order produced by
// json.MarshalIndent (id first, then created_at, reason, actor,
// source_path, then tree) — a real schema would use a header file,
// but for the volumes Phase 4.1 ships at, a small decode is fine.
func readSummary(path string, size int64) (SnapshotSummary, error) {
	f, err := os.Open(path)
	if err != nil {
		return SnapshotSummary{}, err
	}
	defer f.Close()
	// Read the file but stop early at the "tree" key — we only need
	// the header. For simplicity we decode the whole document; the
	// snapshot files we generate are bounded by the live config size
	// which is well under 1 MiB on real deployments.
	data, err := io.ReadAll(f)
	if err != nil {
		return SnapshotSummary{}, err
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return SnapshotSummary{}, err
	}
	return SnapshotSummary{
		ID:         snap.ID,
		CreatedAt:  snap.CreatedAt,
		Reason:     snap.Reason,
		Actor:      snap.Actor,
		SourcePath: snap.SourcePath,
		SizeBytes:  size,
	}, nil
}

// Delete removes a snapshot. It returns nil only when the removal is on stable
// storage.
func (s *FileSnapshotStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := removeFile(s.pathFor(id))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A snapshot that is not there can be one whose deletion ended before this
	// sync.
	if serr := syncDir(s.root); serr != nil && !errors.Is(serr, os.ErrNotExist) {
		return serr
	}
	if err != nil {
		return ErrSnapshotNotFound{ID: id}
	}
	return nil
}

// loadedFile is the content of the config file that Viper's live state was
// last read from, with the updates persisted since. readConfigFile and
// persistSectionToFile keep it. configFileMu guards it.
var loadedFile struct {
	path    string
	content []byte
}

// CaptureCurrent snaps Viper's current AllSettings and the content of the
// active config file into a new Snapshot and persists it via the supplied
// store.
func CaptureCurrent(store SnapshotStore, reason, actor string) (*Snapshot, error) {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	return captureCurrent(store, reason, actor)
}

// captureCurrent is CaptureCurrent without the lock; the caller holds
// configFileMu.
func captureCurrent(store SnapshotStore, reason, actor string) (*Snapshot, error) {
	if store == nil {
		return nil, ErrInvalidSnapshotConfig{Field: "store", Reason: "cannot be nil"}
	}
	var content []byte
	if path := viper.ConfigFileUsed(); path != "" {
		var err error
		if content, err = os.ReadFile(path); err != nil {
			return nil, &WrappedError{Msg: "config: read the configuration file for a snapshot", Err: err}
		}
	}
	return captureWith(store, reason, actor, content)
}

// captureLoaded is captureCurrent for the moment before a reload or a
// rollback, when the file on disk can hold an edit that is not running: it
// records the content that Viper's live state was read from. When that is not known it takes no snapshot, as
// a rollback to it would be refused. The caller holds configFileMu.
func captureLoaded(store SnapshotStore, reason, actor string) (*Snapshot, error) {
	var content []byte
	if path := viper.ConfigFileUsed(); path != "" {
		if path != loadedFile.path || loadedFile.content == nil {
			return nil, ErrInvalidSnapshotConfig{Field: "snapshot.file_content", Reason: "the content the running configuration was read from is not known"}
		}
		content = loadedFile.content
	}
	return captureWith(store, reason, actor, content)
}

// captureWith persists a snapshot of Viper's live state with content as the
// content of the config file. The caller holds configFileMu.
func captureWith(store SnapshotStore, reason, actor string, content []byte) (*Snapshot, error) {
	id, err := newSnapshotID()
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{
		ID:          id,
		CreatedAt:   time.Now().UTC(),
		Reason:      reason,
		Actor:       actor,
		SourcePath:  viper.ConfigFileUsed(),
		Tree:        viper.AllSettings(),
		FileContent: content,
	}
	if err := store.Put(snap); err != nil {
		return nil, err
	}
	return snap, nil
}

// RollbackTo loads snapshot by ID, puts the file content it records back
// at the snapshot's source path (saving the current file aside as
// <path>.rolled-back-<ts>), and triggers Viper to re-read it. The
// pre-rollback state is itself captured as a Snapshot so the
// operator can undo a rollback. Returns the new snapshot ID
// representing the pre-rollback state. That snapshot holds the content the
// running configuration was read from; the file saved aside holds what was on
// disk, which can be an edit that was never loaded.
//
// When it is not known what the running configuration was read from, the
// rollback is refused with ErrInvalidSnapshotConfig before it writes anything.
//
// A snapshot of another file than the active configuration file is refused
// with ErrInvalidSnapshotConfig, one that records no file content with
// ErrSnapshotWithoutFileContent, and one whose content does not load into
// target with ErrSnapshotContentInvalid. When the current file cannot be read
// or saved aside, the rollback stops. The file stays as it is in each case.
//
// The new file is exchanged with the old one in one step. Where that is not
// possible, as for a file that is mounted alone into a container, the old file is
// written over, and the copy of it is in the directory of the store. The rollback
// is refused with ErrConfigFileNotReplaceable when there is no safe place for the
// copy. When another program changed the file meanwhile, the
// rollback is done and the error is an ErrConfigFileChanged, which says where
// the change is.
//
// The running daemon's *app.App is passed as target and picks up the
// rolled-back values; a field whose setting the restored file does not have
// gets the value it had before that setting was loaded.
func RollbackTo(store SnapshotStore, id string, actor string, target interface{}) (string, error) {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	return rollbackTo(store, id, actor, target)
}

// rollbackTo is RollbackTo without the lock; the caller holds
// configFileMu.
func rollbackTo(store SnapshotStore, id string, actor string, target interface{}) (string, error) {
	if store == nil {
		return "", ErrInvalidSnapshotConfig{Field: "store", Reason: "cannot be nil"}
	}
	snap, err := store.Get(id)
	if err != nil {
		return "", err
	}
	if snap.SourcePath == "" {
		return "", ErrInvalidSnapshotConfig{Field: "snapshot.source_path", Reason: "snapshot does not record a source path; cannot rollback safely"}
	}
	// From here on the path is the one that the running daemon reads.
	active := viper.ConfigFileUsed()
	if !sameFile(snap.SourcePath, active) {
		return "", ErrInvalidSnapshotConfig{Field: "snapshot.source_path", Reason: fmt.Sprintf("the snapshot is of %q and the active configuration file is %q", snap.SourcePath, active)}
	}
	if snap.FileContent == nil {
		return "", ErrSnapshotWithoutFileContent{ID: id}
	}
	if err := probeConfig(snap.FileContent, target); err != nil {
		return "", ErrSnapshotContentInvalid{ID: id, cause: err}
	}
	// The path is resolved once, so each step below works on the same name.
	path, err := filepath.EvalSymlinks(active)
	if err != nil {
		return "", &WrappedError{Msg: "config: read the configuration file to save it aside", Err: err}
	}
	file, err := readStandingFile(path)
	if err != nil {
		return "", &WrappedError{Msg: "config: read the configuration file to save it aside", Err: err}
	}
	// Capture the running state first so the rollback is undoable. The file
	// can hold an edit that does not load, so its content is no undo.
	preRollback, err := captureLoaded(store, "pre-rollback to "+id, actor)
	if err != nil {
		return "", err
	}
	suffix := ".rolled-back-" + fileStamp()
	saved, displaced, err := file.replaceKeeping(snap.FileContent, path+suffix)
	if err != nil && exchangeImpossible(err) {
		return preRollback.ID, rollbackInPlace(store, file, snap.FileContent, suffix, err, target)
	}
	if err != nil {
		return preRollback.ID, &WrappedError{Msg: "config: write the rolled-back configuration file", Err: err}
	}
	// An edit made meanwhile is not put back: that needs a second exchange,
	// which another edit can come before again, and the rollback would be
	// neither done nor undone. The rollback completes, with the edited file
	// kept beside it, and the caller is told.
	var changed error
	if displaced.edited {
		displaced.restrict()
		changed = ErrConfigFileChanged{Path: path, SavedAs: displaced.name}
	} else {
		displaced.keepAs(saved)
	}
	if err := errors.Join(displaced.accessErr, syncDir(filepath.Dir(path))); err != nil {
		return preRollback.ID, &WrappedError{Msg: "config: write the rolled-back configuration file", Err: errors.Join(err, changed)}
	}
	// Re-read into Viper + the app struct.
	if _, err := reloadFromDisk(target); err != nil {
		return preRollback.ID, errors.Join(err, changed)
	}
	if changed == nil && !bytes.Equal(loadedFile.content, snap.FileContent) {
		// The edit came after the exchange. It is in the file and is what runs.
		changed = ErrConfigFileChanged{Path: path}
	}
	return preRollback.ID, changed
}

// rollbackInPlace is the part of rollbackTo from the write on, for a file that
// cannot be exchanged for the reason cause.
func rollbackInPlace(store SnapshotStore, file *standingFile, content []byte, suffix string, cause error, target interface{}) error {
	written, err := file.writeOver(store, content, suffix, cause)
	if err != nil {
		return &WrappedError{Msg: "config: write the rolled-back configuration file", Err: errors.Join(err, written.changed())}
	}
	if _, err := reloadFromDisk(target); err != nil {
		return errors.Join(err, written.changed())
	}
	if !bytes.Equal(loadedFile.content, content) {
		written.late = true
	}
	return written.changed()
}

// sameFile says whether two paths name one file. The spelling of a path does not
// tell: after a symbolic link, ".." is the directory above the one the link
// names, so "link/../config.yaml" need not be "config.yaml". Equal paths are the
// same file even when there is none, which the read of the file then reports.
func sameFile(a, b string) bool {
	if a == b {
		return true
	}
	first, err := os.Stat(a)
	if err != nil {
		return false
	}
	second, err := os.Stat(b)
	return err == nil && os.SameFile(first, second)
}

// The steps of giving a file its access; a test replaces one to record it or
// make it fail.
var (
	chownFile = (*os.File).Chown
	readACL   = readAccessACL
	setACL    = writeAccessACL
)

// The steps that depend on the system; a test replaces one to make it fail.
// Where exchangeSupported is false the file is written over: see writeOver.
var (
	exchangeSupported = canExchange
	exchangeFiles     = exchangePaths
	writerOf          = findWriter
)

// standingFile is the configuration file as it was at one moment: its content
// and its access.
type standingFile struct {
	path    string
	info    os.FileInfo
	content []byte
	acl     []byte
	// aclErr is why it is not known whether the file has an access control
	// list, and which.
	aclErr error
	writer writerState
}

// writerState says whether some process has a file open for writing.
type writerState int

const (
	// writerUnknown: the system or the file system does not tell.
	writerUnknown writerState = iota
	noWriter
	hasWriter
)

var errNotRegular = errors.New("not a regular file")

// readStandingFile reads the regular file at path, which is no symbolic link.
func readStandingFile(path string) (*standingFile, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, &os.PathError{Op: "read", Path: path, Err: errNotRegular}
	}
	acl, aclErr := readACL(f)
	// Asked before the read: a writer that ended before this has written all
	// that the read sees.
	writer := writerOf(f)
	content, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return &standingFile{path: path, info: info, content: content, acl: acl, aclErr: aclErr, writer: writer}, nil
}

// owner returns the user, the group and whether the file has a second name.
func (s *standingFile) owner() (uid, gid int, linked bool) {
	st, ok := s.info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, -1, false
	}
	return int(st.Uid), int(st.Gid), st.Nlink > 1
}

// giveAccess gives f, which has no access ACL, the owner, group, permissions
// and access ACL of s.
func (s *standingFile) giveAccess(f *os.File) error {
	uid, gid, _ := s.owner()
	if err := chownFile(f, uid, gid); err != nil {
		return err
	}
	if s.acl != nil {
		if err := setACL(f, s.acl); err != nil {
			return ErrConfigFileACL{Path: s.path, Cause: err}
		}
		if aclHoldsMode {
			return nil
		}
	}
	return f.Chmod(s.info.Mode().Perm())
}

// sameAccess reports whether s and o are open to the same users.
func (s *standingFile) sameAccess(o *standingFile) bool {
	uid, gid, _ := s.owner()
	ouid, ogid, _ := o.owner()
	return uid == ouid && gid == ogid && s.info.Mode() == o.info.Mode() && bytes.Equal(s.acl, o.acl)
}

// displacedFile is the file that an exchange took from its path.
type displacedFile struct {
	// name is where it is now.
	name string
	// edited is set when it is not the file that was read before, or when a
	// process has it open for writing and so can still change it.
	edited bool
	// linked is set when it has another name too.
	linked bool
	writer writerState
	// accessErr is why the new file did not get an access that was changed
	// between the read and the exchange.
	accessErr error
}

// replaceKeeping saves the content of s in a file of its own, named as
// createBeside names aside, and then does what replace does. When the exchange is
// impossible, nothing stays beside the file.
func (s *standingFile) replaceKeeping(content []byte, aside string) (string, displacedFile, error) {
	if err := s.exchangeable(); err != nil {
		return "", displacedFile{}, err
	}
	saved, err := saveAside(aside, s.content)
	if err != nil {
		return "", displacedFile{}, err
	}
	displaced, err := s.replace(content, aside)
	if err != nil && exchangeImpossible(err) {
		err = errors.Join(err, removeFile(saved))
	}
	return saved, displaced, err
}

// exchangeable returns why it is known, before anything is written, that no file
// can take the place of s.
func (s *standingFile) exchangeable() error {
	if !exchangeSupported {
		return errors.ErrUnsupported
	}
	if s.aclErr != nil {
		return ErrConfigFileACL{Path: s.path, Cause: s.aclErr}
	}
	return nil
}

// replace puts content at the path of s in one step and returns the file that
// was there. The new file has the access of the old one.
//
// It writes the new file under a name of its own beside the path, which begins
// with aside, and exchanges the two. So the path always names a whole file, and
// what it named before is not overwritten: it is under the other name, from the
// moment of the exchange on and after a crash too, whatever was written to it
// since s was read. The caller removes it or keeps it, and then syncs the
// directory. When replace fails, the path names what it named before.
func (s *standingFile) replace(content []byte, aside string) (displacedFile, error) {
	if err := s.exchangeable(); err != nil {
		return displacedFile{}, err
	}
	f, err := createBeside(aside)
	if err != nil {
		return displacedFile{}, err
	}
	err = fillFile(f, content, s.giveAccess)
	if err != nil {
		return displacedFile{}, err
	}
	if err := exchangeFiles(f.Name(), s.path); err != nil {
		return displacedFile{}, errors.Join(err, removeFile(f.Name()))
	}
	return s.compareWith(f.Name()), nil
}

// compareWith compares s with the file now at name.
func (s *standingFile) compareWith(name string) displacedFile {
	old, err := readStandingFile(name)
	if err != nil || old.aclErr != nil {
		// It cannot be shown to be the file that was read.
		return displacedFile{name: name, edited: true}
	}
	_, _, linked := old.owner()
	d := displacedFile{name: name, linked: linked, writer: old.writer}
	d.edited = old.writer == hasWriter || !os.SameFile(old.info, s.info) || !bytes.Equal(old.content, s.content)
	if !old.sameAccess(s) {
		// The new file must not stay open to a user that was shut out
		// meanwhile.
		d.edited = true
		d.accessErr = giveAccessAt(s.path, old)
	}
	return d
}

// giveAccessAt gives the file at path the access of s.
func giveAccessAt(path string, s *standingFile) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	err = setACL(f, nil)
	if err == nil {
		err = s.giveAccess(f)
	}
	if err == nil {
		err = syncFile(f)
	}
	return errors.Join(err, closeFile(f))
}

// restrict makes the file readable and writable by its owner only, as the
// copies are, and syncs it. It reports whether that was done; when not, the file
// keeps the access it had at its path. A file with another name keeps it too, as
// the access belongs to both names.
func (d displacedFile) restrict() bool {
	if d.linked {
		return false
	}
	f, err := os.OpenFile(d.name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	err = setACL(f, nil)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = syncFile(f)
	}
	return errors.Join(err, closeFile(f)) == nil
}

// keepAs puts the unedited file in the place of its copy at saved. A process
// that opened it before the exchange and writes to it later then writes to the
// copy, not to a file without a name. When that cannot be done, saved still
// holds the content, and the file stays beside it or under its other name.
func (d displacedFile) keepAs(saved string) {
	if d.linked {
		_ = removeFile(d.name)
		return
	}
	if d.restrict() {
		_ = renameFile(d.name, saved)
	}
}

// The steps of writing a file; a test replaces one to record it or make it
// fail.
var (
	syncFile   = (*os.File).Sync
	closeFile  = (*os.File).Close
	renameFile = os.Rename
	removeFile = os.Remove
	syncDir    = syncDirectory
)

// syncDirectory makes the names in the directory dir durable.
func syncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// fillFile writes content to the new file f, lets setAccess (when not nil)
// set its access, syncs it and closes it. When a step fails it removes f.
//
// It first removes the ACL that f has from a default ACL of its directory, so
// f is open to nobody that setAccess does not name.
func fillFile(f *os.File, content []byte, setAccess func(*os.File) error) error {
	err := setACL(f, nil)
	if err == nil {
		_, err = f.Write(content)
	}
	if err == nil && setAccess != nil {
		err = setAccess(f)
	}
	if err == nil {
		err = syncFile(f)
	}
	if cerr := closeFile(f); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

// writeFile puts content at path in one step: it writes a temporary file in
// the same directory and renames it, so path holds the old content or the new
// one, never a part. The file has mode 0600 unless setAccess changes it. When
// writeFile returns nil, the file and its name are on stable storage. When only
// the last step, the sync of the directory, fails, path holds the new content.
func writeFile(path string, content []byte, setAccess func(*os.File) error) error {
	// os.CreateTemp creates the file with mode 0600.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.tmp")
	if err != nil {
		return err
	}
	if err := fillFile(tmp, content, setAccess); err != nil {
		return err
	}
	if err := renameFile(tmp.Name(), path); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	return syncDir(filepath.Dir(path))
}

// rollbackTime is the time in the name of a file kept beside the configuration
// file; a test replaces it.
var rollbackTime = time.Now

// fileStamp is the time of now as it stands in a file name.
func fileStamp() string {
	return rollbackTime().UTC().Format("20060102T150405Z")
}

// createBeside creates a new file of mode 0600 at name, or, when that name is
// taken, at the name with -2, -3 and so on, so it never opens an existing file.
func createBeside(name string) (*os.File, error) {
	free := name
	for n := 2; ; n++ {
		f, err := os.OpenFile(free, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if !errors.Is(err, os.ErrExist) {
			return f, err
		}
		free = fmt.Sprintf("%s-%d", name, n)
	}
}

// saveAside writes content to a new file at the first free name of
// createBeside and returns that name. When saveAside returns nil, the copy is on
// stable storage; when it fails, it leaves no copy.
func saveAside(name string, content []byte) (string, error) {
	f, err := createBeside(name)
	if err != nil {
		return "", err
	}
	if err := fillFile(f, content, nil); err != nil {
		return "", err
	}
	if err := syncDir(filepath.Dir(name)); err != nil {
		return "", errors.Join(err, os.Remove(f.Name()))
	}
	return f.Name(), nil
}

// ErrConfigFileChanged is returned by a rollback, and wrapped in
// ErrApplySectionFailed by a persisted section update, when another program
// changed the configuration file while it was being replaced, or had it open for
// writing and so could still change it. The operation was
// completed all the same. SavedAs is the file that holds the edit, or what the
// file held when it was last looked at. No edit is lost, except one in a file that
// cannot be exchanged, between the last look and the write.
// When SavedAs is empty, the edit came after the replacement, so it is what the
// configuration file holds: a rollback loaded it, and a section update runs but
// is in the file only if the edit kept it.
type ErrConfigFileChanged struct {
	Path    string
	SavedAs string
}

func (e ErrConfigFileChanged) Error() string {
	if e.SavedAs == "" {
		return fmt.Sprintf("config: %s was edited just after it was replaced; the file holds the edit", e.Path)
	}
	return fmt.Sprintf("config: %s was edited, or was open for writing, while it was being replaced; the replacement is done and the file as it was then is kept as %s", e.Path, e.SavedAs)
}

// ErrConfigFileNotReplaceable is returned when the configuration file cannot be
// exchanged with another one, and what it holds can be saved nowhere that outlives
// a crash and the file system of a container. Writing over the file would then put
// its only copy at risk, so it is not done.
type ErrConfigFileNotReplaceable struct {
	Path  string
	Cause error
}

func (e ErrConfigFileNotReplaceable) Error() string {
	return fmt.Sprintf("config: %s cannot be exchanged with another file, and there is no safe place for a copy of it, so it is not written over; the file is unchanged: %v", e.Path, e.Cause)
}

func (e ErrConfigFileNotReplaceable) Unwrap() error {
	return e.Cause
}

// ErrConfigFileACL is returned when it cannot be shown that the configuration
// file has no access control list, or when the one it has cannot be given to the
// file that replaces it. A file open to other users than before must not take
// its place, so the file is written over instead. A caller sees this error when
// there is no safe place for a copy either, and when an access that was changed
// during the exchange cannot be carried over.
type ErrConfigFileACL struct {
	Path  string
	Cause error
}

func (e ErrConfigFileACL) Error() string {
	return fmt.Sprintf("config: the access control list of %s cannot be read or carried over: %v", e.Path, e.Cause)
}

func (e ErrConfigFileACL) Unwrap() error {
	return e.Cause
}

// newSnapshotID returns a short, time-ordered identifier. We use a
// monotonic prefix (RFC3339Nano timestamp) plus 32 bits of randomness
// so concurrent captures don't collide.
func newSnapshotID() (string, error) {
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return "", err
	}
	ts := time.Now().UTC().Format("20060102T150405.000000000Z")
	return strings.ReplaceAll(ts, ".", "") + "-" + hex.EncodeToString(suffix), nil
}

// ErrSnapshotContentInvalid is returned when a rollback is asked to restore
// file content that does not parse or decode into the configuration. The
// message leaves out the decoder's, which can quote a secret value; that one
// is reachable through Unwrap.
type ErrSnapshotContentInvalid struct {
	ID    string
	cause error
}

func (e ErrSnapshotContentInvalid) Error() string {
	return "config: snapshot " + e.ID + " holds a configuration file that does not load; the configuration file is unchanged"
}

func (e ErrSnapshotContentInvalid) Unwrap() error {
	return e.cause
}

// ErrSnapshotNotFound is returned when a snapshot ID has no
// corresponding row.
type ErrSnapshotNotFound struct {
	ID string
}

func (e ErrSnapshotNotFound) Error() string {
	return "config: snapshot not found: " + e.ID
}

// ErrSnapshotWithoutFileContent is returned by RollbackTo for a snapshot
// that does not record the content of the configuration file: one taken
// before snapshots recorded it, or one taken when the content was not known.
// Its Tree also holds defaults, flags and environment values, so writing the
// Tree would make all of them settings of the file.
type ErrSnapshotWithoutFileContent struct {
	ID string
}

func (e ErrSnapshotWithoutFileContent) Error() string {
	return "config: snapshot " + e.ID + " does not record the content of the configuration file, so the file cannot be rolled back to it"
}

// ErrInvalidSnapshotConfig is the validation error type for
// snapshot-store construction and capture parameters.
type ErrInvalidSnapshotConfig struct {
	Field  string
	Reason string
}

func (e ErrInvalidSnapshotConfig) Error() string {
	return fmt.Sprintf("config: invalid snapshot config: %s: %s", e.Field, e.Reason)
}
