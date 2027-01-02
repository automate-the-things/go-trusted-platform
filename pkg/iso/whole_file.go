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
	"io/fs"
	"os"
	"path/filepath"
)

// temporaryFilePattern matches the names writeWholeFile gives its temporary
// files: a dot, the name of the finished file, and .tmp- with a number.
const temporaryFilePattern = ".*.tmp-[0-9]*"

// writeWholeFile puts what write produces at path with the given mode. The
// data goes to a temporary file of its own in the same directory, which is
// renamed to path only when it is complete, on the disk and closed, and ctx is
// not done: an error up to then leaves an earlier file at path as it was and no
// temporary file, and two writers of one path do not touch each other's data.
// The folder goes to the disk last. An error there says that a power cut may
// bring the earlier file back; path holds the whole new one.
//
// A link at path is replaced by the file, and what it names stays as it is:
// most files go into a staging tree that a build may use again, and a link
// there must not lead a write out of it.
//
// A killed build can leave its temporary file behind. Its name starts with a
// dot and ends in a number, so no pattern for a finished file (*.apk,
// APKINDEX*) matches it, and temporaryFilePattern keeps it out of the ISO.
func writeWholeFile(ctx context.Context, path string, mode fs.FileMode, write func(*os.File) error) (err error) {
	// A rename would put a regular file in the place of a device or a pipe.
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() && info.Mode().Type() != fs.ModeSymlink {
		return &MessageError{Msg: path + " exists and is not a regular file"}
	}

	out, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	closed, named := false, false
	defer func() {
		if err == nil || named {
			return
		}
		if !closed {
			err = errors.Join(err, out.Close())
		}
		err = errors.Join(err, os.Remove(out.Name()))
	}()

	if err := write(out); err != nil {
		return err
	}
	if err := out.Chmod(mode); err != nil {
		return err
	}
	closed = true
	if err := errors.Join(syncOutput(out), closeOutput(out)); err != nil {
		return err
	}
	// A build that was cancelled while the last bytes went out publishes
	// nothing.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(out.Name(), path); err != nil {
		return err
	}
	named = true
	return syncFolder(path)
}

// syncFolder puts the folder path stands in on the disk, and with it the name
// path has just taken.
func syncFolder(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(syncOutput(dir), dir.Close())
}

// followLink returns the path of the file a link at path names, and path
// itself when it is no link. A link that names no file is an error.
func followLink(path string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return path, nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode().Type() != fs.ModeSymlink {
		return path, nil
	}
	return filepath.EvalSymlinks(path)
}
