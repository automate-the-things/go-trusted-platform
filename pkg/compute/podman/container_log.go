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

package podman

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	// stdoutLogFile and stderrLogFile hold what a container wrote since its
	// last start, in its bundle directory.
	stdoutLogFile = "stdout.log"
	stderrLogFile = "stderr.log"

	// maxContainerLogBytes bounds what a read takes of one output into memory.
	maxContainerLogBytes = 64 << 20

	// maxCreateErrorBytes bounds what is logged of a failed create.
	maxCreateErrorBytes = 4 << 10
)

// logSizeError is an output that is longer than a read takes.
type logSizeError struct {
	name string
}

func (e *logSizeError) Error() string {
	return fmt.Sprintf("%s is longer than %d bytes", e.name, maxContainerLogBytes)
}

// startLog is the log of a start that is not yet known to succeed. The
// container has the files themselves as its outputs, so it goes on writing
// when this process ends.
type startLog struct {
	bundle         string
	dir            string
	stdout, stderr *os.File
}

// newStartLog makes the files in a directory of their own, so a start that the
// OCI runtime refuses leaves the log of a running container alone.
func newStartLog(bundle string) (*startLog, error) {
	dir, err := os.MkdirTemp(bundle, "start-")
	if err != nil {
		return nil, err
	}
	l := &startLog{bundle: bundle, dir: dir}
	if l.stdout, err = createLogFile(dir, stdoutLogFile); err == nil {
		l.stderr, err = createLogFile(dir, stderrLogFile)
	}
	if err != nil {
		return nil, errors.Join(err, l.close())
	}
	return l, nil
}

// createLogFile makes one log. Appending keeps what is there when a program
// opens its output again through /dev/stdout.
func createLogFile(dir, name string) (*os.File, error) {
	return os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_RDWR|os.O_APPEND, 0o600)
}

// keep makes the files the log of the container.
func (l *startLog) keep() error {
	for _, name := range []string{stdoutLogFile, stderrLogFile} {
		if err := os.Rename(filepath.Join(l.dir, name), filepath.Join(l.bundle, name)); err != nil {
			return err
		}
	}
	return nil
}

// createError gives the end of what a failed create wrote to stderr.
func (l *startLog) createError() string {
	info, err := l.stderr.Stat()
	if err != nil {
		return ""
	}
	from := max(0, info.Size()-maxCreateErrorBytes)
	// What cannot be read is missing from a log line, nothing more.
	data, _ := io.ReadAll(io.NewSectionReader(l.stderr, from, maxCreateErrorBytes))
	return string(data)
}

// close releases the files of this process and removes what was not kept.
func (l *startLog) close() error {
	var errs []error
	for _, f := range []*os.File{l.stdout, l.stderr} {
		if f != nil {
			errs = append(errs, f.Close())
		}
	}
	return errors.Join(append(errs, os.RemoveAll(l.dir))...)
}

// readLogFile gives one output of a container. It is empty for a container
// that was not started, and when nothing was written since the given time: the
// lines have no times of their own, so an output is left out whole or not at
// all.
func readLogFile(bundle, name string, since *time.Time) ([]byte, error) {
	f, err := os.Open(filepath.Join(bundle, name))
	if errors.Is(err, fs.ErrNotExist) {
		return []byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	if since != nil {
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if info.ModTime().Before(*since) {
			return []byte{}, nil
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxContainerLogBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxContainerLogBytes {
		return nil, &logSizeError{name: name}
	}
	return data, nil
}
