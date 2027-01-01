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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"syscall"
)

// The second way to put a content into the configuration file, for a file that
// cannot be exchanged with another one: it is written over. The file is then for
// a moment neither the old one nor the new one, so what it held is first saved
// where it outlives a crash and the file system of a container.

// The steps of writing over a file; a test replaces one to record it or make it
// fail.
var (
	writeFileAt  = (*os.File).WriteAt
	truncateFile = (*os.File).Truncate
	mountedAlone = isMountPoint
)

// onOtherDevice says whether the file at path is on another device than its
// directory, as a file mounted over another one mostly is.
func onOtherDevice(path string) bool {
	file, err := os.Lstat(path)
	if err != nil {
		return false
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return false
	}
	fst, ok := file.Sys().(*syscall.Stat_t)
	dst, dok := dir.Sys().(*syscall.Stat_t)
	return ok && dok && fst.Dev != dst.Dev
}

// exchangeImpossible says whether err is one of a file that cannot be exchanged
// with another: the system or the file system does not do it, the file is a mount
// point, no file can be made beside it, or none that is open to the same users.
// Any other failure, such as one of the disk or a file that is gone, stops the
// operation.
func exchangeImpossible(err error) bool {
	if errors.As(err, new(ErrConfigFileACL)) {
		return true
	}
	for _, cause := range []error{
		errors.ErrUnsupported, os.ErrPermission,
		syscall.EINVAL, syscall.EBUSY, syscall.EXDEV,
		syscall.EROFS, syscall.ENAMETOOLONG, syscall.ENOSPC, syscall.EDQUOT,
	} {
		if errors.Is(err, cause) {
			return true
		}
	}
	return false
}

// unfinishedName is the name, in the directory of a FileSnapshotStore, of the
// record of a write that has begun and not ended.
const unfinishedName = "unfinished-write"

// unfinishedWrite is that record. With it the next start can tell a file that
// is partly written from one that somebody repaired.
type unfinishedWrite struct {
	// Path is the file that is written over.
	Path string `json:"path"`
	// Copy is the name, in the directory of the record, of the file that holds
	// what Path held before.
	Copy string `json:"copy"`
	// Content is what is written.
	Content []byte `json:"content"`
}

// copyKeeper is a place for what a file held before it is written over.
type copyKeeper interface {
	// keepCopy saves content under the first free name of createBeside and
	// returns the path. When it returns nil, the copy is on stable storage.
	keepCopy(name string, content []byte) (string, error)
	// beginWrite records, on stable storage, that a write begins.
	beginWrite(w unfinishedWrite) error
	// endWrite removes the record.
	endWrite() error
}

func (s *FileSnapshotStore) keepCopy(name string, content []byte) (string, error) {
	return saveAside(filepath.Join(s.root, name), content)
}

func (s *FileSnapshotStore) beginWrite(w unfinishedWrite) error {
	body, err := json.Marshal(w)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(s.root, unfinishedName), body, nil)
}

func (s *FileSnapshotStore) endWrite() error {
	if err := removeFile(filepath.Join(s.root, unfinishedName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(s.root)
}

// besideKeeper keeps the copy beside the file, for a caller without a snapshot
// store. A start does not look there, so it records nothing.
type besideKeeper struct{ dir string }

func (k besideKeeper) keepCopy(name string, content []byte) (string, error) {
	return saveAside(filepath.Join(k.dir, name), content)
}

func (besideKeeper) beginWrite(unfinishedWrite) error { return nil }

func (besideKeeper) endWrite() error { return nil }

// maxCopyName is the length of the part of a file name that the name of a copy
// keeps, so that there is room for the rest.
const maxCopyName = 180

// keepBefore saves the content of s in the store, or, when that cannot be done,
// beside the file. Beside a file that is mounted alone is the file system of the
// container, which goes away with it, so there is no second place then.
func (s *standingFile) keepBefore(store SnapshotStore, name string) (copyKeeper, string, error) {
	err := errNoSnapshotStore
	if keeper, ok := store.(copyKeeper); ok {
		var saved string
		if saved, err = keeper.keepCopy(name, s.content); err == nil {
			return keeper, saved, nil
		}
	}
	if mountedAlone(s.path) {
		return nil, "", err
	}
	beside := besideKeeper{dir: filepath.Dir(s.path)}
	saved, berr := beside.keepCopy(name, s.content)
	if berr != nil {
		return nil, "", errors.Join(err, berr)
	}
	return beside, saved, nil
}

var (
	errNoSnapshotStore = errors.New("there is no snapshot store to keep a copy in")
	errKeepsChanging   = errors.New("another program keeps changing the file")
)

// writtenOver is a file that was written over.
type writtenOver struct {
	path string
	// saved is the copy of what was read first.
	saved string
	// edited is the copy of an edit that came after that, "" when none was
	// seen.
	edited string
	// open is set when a process had the file open for writing, and so could
	// change it at a moment when that is not seen.
	open bool
	// late is set when the file holds an edit that came after the write.
	late bool
}

// changed is the ErrConfigFileChanged of each edit that was seen, or nil.
func (w writtenOver) changed() error {
	var errs []error
	switch {
	case w.edited != "":
		errs = append(errs, ErrConfigFileChanged{Path: w.path, SavedAs: w.edited})
	case w.open && !w.late:
		errs = append(errs, ErrConfigFileChanged{Path: w.path, SavedAs: w.saved})
	}
	if w.late {
		errs = append(errs, ErrConfigFileChanged{Path: w.path})
	}
	return errors.Join(errs...)
}

// writeOver writes content over the file s. It is the way for a file that cannot
// be exchanged, for the reason cause. The file stays the same one, so its owner,
// permissions and access control list stay too.
//
// It saves what the file holds, and looks at the file again just before it
// writes: an edit that came meanwhile is saved too. It reads the file back after
// the write, so an edit that came later is seen, and is in the file. What cannot
// be seen is an edit in the file itself between the last look and the write: it
// is written over, and no system says so. Of one that comes during the write only
// a part can stay, which is seen. When a process had the file open for writing at
// the last look, the caller is told that its edit can have been lost.
//
// When the write fails, the file gets back what it held. When that fails too the
// error is an ErrConfigFileHalfWritten, which names the copy. The record of the
// write then stays, as it does after a crash, and RestoreConfigFile puts the copy
// back.
func (s *standingFile) writeOver(store SnapshotStore, content []byte, suffix string, cause error) (writtenOver, error) {
	name := filepath.Base(s.path)
	name = name[:min(len(name), maxCopyName)] + suffix
	keeper, saved, err := s.keepBefore(store, name)
	if err != nil {
		return writtenOver{}, ErrConfigFileNotReplaceable{Path: s.path, Cause: errors.Join(cause, err)}
	}
	w := writtenOver{path: s.path, saved: saved}
	f, last, err := w.openForWrite(keeper, s, name, content)
	if err != nil {
		// The file was not touched. A copy of an edit stays, as the file can
		// be gone.
		err = errors.Join(err, keeper.endWrite())
		if w.edited == "" && !errors.Is(err, os.ErrNotExist) {
			err = errors.Join(err, removeFile(saved))
		}
		return writtenOver{}, err
	}
	// What was written is synced before this, so the close has nothing to lose.
	defer f.Close()
	err = overwrite(f, content)
	var now []byte
	if err == nil {
		now, err = readWhole(f)
	}
	if err != nil {
		return writtenOver{}, w.putBack(keeper, f, last, content, err)
	}
	w.late = !bytes.Equal(now, content) || !namesFile(s.path, f)
	return w, keeper.endWrite()
}

// openForWrite opens the file for the write, when what it holds has a copy and the
// write is recorded. It returns what the file held at that moment.
func (w *writtenOver) openForWrite(keeper copyKeeper, s *standingFile, name string, content []byte) (*os.File, []byte, error) {
	last, saved := s.content, w.saved
	for range 5 {
		if err := keeper.beginWrite(unfinishedWrite{Path: w.path, Copy: filepath.Base(saved), Content: content}); err != nil {
			return nil, nil, err
		}
		// Asked before the file is opened for writing here.
		standing, err := readStandingFile(w.path)
		if err != nil {
			return nil, nil, err
		}
		f, err := os.OpenFile(w.path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, nil, err
		}
		now, err := readWhole(f)
		if err == nil && bytes.Equal(now, last) {
			w.open = standing.writer == hasWriter
			return f, last, nil
		}
		_ = f.Close()
		if err != nil {
			return nil, nil, err
		}
		if saved, err = keeper.keepCopy(name, now); err != nil {
			return nil, nil, err
		}
		last, w.edited = now, saved
	}
	return nil, nil, &os.PathError{Op: "write", Path: w.path, Err: errKeepsChanging}
}

// putBack gives f, after a write of content that failed for the reason cause,
// what it held before. When f holds something that is of neither, another program
// has written it meanwhile, and it stays.
func (w *writtenOver) putBack(keeper copyKeeper, f *os.File, before, content []byte, cause error) error {
	if now, err := readWhole(f); err == nil && !partlyWritten(now, before, content) {
		return errors.Join(cause, ErrConfigFileChanged{Path: w.path}, keeper.endWrite())
	}
	if err := overwrite(f, before); err != nil {
		saved := w.saved
		if w.edited != "" {
			saved = w.edited
		}
		return ErrConfigFileHalfWritten{Path: w.path, SavedAs: saved, Cause: errors.Join(cause, err)}
	}
	err := errors.Join(cause, keeper.endWrite())
	if w.edited == "" {
		err = errors.Join(err, removeFile(w.saved))
	}
	return err
}

// overwrite makes content the whole content of f and syncs it. The end of a
// longer content is cut off last, so at each moment each byte is one of the old
// content or one of the new one: see partlyWritten.
func overwrite(f *os.File, content []byte) error {
	if _, err := writeFileAt(f, content, 0); err != nil {
		return err
	}
	if err := truncateFile(f, int64(len(content))); err != nil {
		return err
	}
	return syncFile(f)
}

// readWhole returns the content of f.
func readWhole(f *os.File) ([]byte, error) {
	return io.ReadAll(io.NewSectionReader(f, 0, math.MaxInt64))
}

// namesFile says whether path names the open file f.
func namesFile(path string, f *os.File) bool {
	opened, err := f.Stat()
	if err != nil {
		return false
	}
	named, err := os.Lstat(path)
	return err == nil && os.SameFile(opened, named)
}

// partlyWritten says whether now can be what a write of content over before left
// when it was cut short: each byte is the one of before or of content at its
// place, or zero, as a part that did not reach the disk reads after a loss of
// power.
func partlyWritten(now, before, content []byte) bool {
	if len(now) > max(len(before), len(content)) {
		return false
	}
	for i, b := range now {
		old := i < len(before) && b == before[i]
		written := i < len(content) && b == content[i]
		if b != 0 && !old && !written {
			return false
		}
	}
	return true
}

// RestoreConfigFile ends what a crash left of a rollback or of a persisted update
// that was writing over the configuration file. dir is the directory of the
// FileSnapshotStore. It is called before the file is read.
//
// A file that is partly written gets back what it held before the write, and
// RestoreConfigFile returns its path; the partly written content is kept beside
// the copy. A file that is whole, the old one or the new one, stays, and so does
// one that holds something else, as somebody has repaired or replaced it. The path
// is then empty, as it is when no write was cut short.
//
// When the content cannot be put back, the error is an ErrConfigFileHalfWritten,
// which names the copy.
func RestoreConfigFile(dir string) (string, error) {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", ignoreMissing(err)
	}
	store := &FileSnapshotStore{root: root}
	record := filepath.Join(root, unfinishedName)
	body, err := os.ReadFile(record)
	if err != nil {
		return "", ignoreMissing(err)
	}
	var w unfinishedWrite
	if err := json.Unmarshal(body, &w); err != nil {
		return "", &WrappedError{Msg: "config: decode " + record, Err: err}
	}
	// The record stays when the file is not there, as on a system where it is
	// not mounted.
	standing, err := readStandingFile(w.Path)
	if err != nil {
		return "", ignoreMissing(err)
	}
	saved := filepath.Join(root, filepath.Base(w.Copy))
	before, err := os.ReadFile(saved)
	if err != nil {
		return "", ErrConfigFileHalfWritten{Path: w.Path, SavedAs: saved, Cause: err}
	}
	if bytes.Equal(standing.content, before) || bytes.Equal(standing.content, w.Content) ||
		!partlyWritten(standing.content, before, w.Content) {
		// Nothing is to be done, so a record that cannot be removed is no
		// reason not to start: the next start comes to the same answer.
		_ = store.endWrite()
		return "", nil
	}
	if err := store.putBackAfterCrash(w, standing.content, before); err != nil {
		return "", ErrConfigFileHalfWritten{Path: w.Path, SavedAs: saved, Cause: err}
	}
	return w.Path, nil
}

// putBackAfterCrash saves part, which the file holds, and writes before over it.
func (s *FileSnapshotStore) putBackAfterCrash(w unfinishedWrite, part, before []byte) error {
	if _, err := s.keepCopy(filepath.Base(w.Copy)+".half-written", part); err != nil {
		return err
	}
	f, err := os.OpenFile(w.Path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := overwrite(f, before); err != nil {
		return err
	}
	return s.endWrite()
}

// ignoreMissing is nil for the error of a path that is not there.
func ignoreMissing(err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil
	}
	return err
}

// ErrConfigFileHalfWritten is returned when the configuration file was written
// over, the write was cut short, and the file could not get back what it held.
// SavedAs is the file that holds it, whole.
type ErrConfigFileHalfWritten struct {
	Path    string
	SavedAs string
	Cause   error
}

func (e ErrConfigFileHalfWritten) Error() string {
	return fmt.Sprintf("config: %s is only partly written; what it held before is in %s, copy that file over it: %v", e.Path, e.SavedAs, e.Cause)
}

func (e ErrConfigFileHalfWritten) Unwrap() error {
	return e.Cause
}
