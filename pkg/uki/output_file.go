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

package uki

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// writeOutputFile writes what build produces to outputPath as an executable
// file. The data goes to a temporary file in the same directory, which is
// renamed over outputPath only once it is complete and synced, so a failure at
// any step leaves an existing file as it was and no partial file behind.
func writeOutputFile(outputPath string, build func(io.Writer) error) (retErr error) {
	// A symlink at the path keeps pointing at the file it names.
	target := outputPath
	if resolved, err := filepath.EvalSymlinks(outputPath); err == nil {
		target = resolved
	}
	// A rename would put a regular file in the place of a device or a pipe.
	if info, err := os.Lstat(target); err == nil && !info.Mode().IsRegular() {
		return &WrappedError{
			Msg: "failed to create output file",
			Err: &fs.PathError{Op: "create", Path: outputPath, Err: fs.ErrExist},
		}
	}

	dir := filepath.Dir(target)
	file, err := os.CreateTemp(dir, "."+filepath.Base(target)+".tmp-*")
	if err != nil {
		return &WrappedError{Msg: "failed to create output file", Err: err}
	}
	tmpPath := file.Name()
	defer func() {
		if retErr != nil {
			_ = file.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := build(file); err != nil {
		return err
	}

	// CRITICAL: fsync the UKI file to ensure all data is flushed to disk.
	// FAT32 on real SATA SSDs can lose data without explicit fsync.
	if err := file.Sync(); err != nil {
		return &WrappedError{Msg: "failed to sync UKI file to disk", Err: err}
	}
	if err := file.Close(); err != nil {
		return &WrappedError{Msg: "failed to close UKI file", Err: err}
	}
	if err := os.Chmod(tmpPath, 0755); err != nil {
		return &WrappedError{Msg: "failed to set executable permissions", Err: err}
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return &WrappedError{Msg: "failed to move UKI file into place", Err: err}
	}

	// Best effort: not every filesystem can sync a directory, and the file is
	// complete whether or not the rename has reached the disk.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
