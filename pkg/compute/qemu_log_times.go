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

package compute

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	// logTimeStep is how often a running machine's transcript is looked at,
	// and the least time between two records of its index.
	logTimeStep = time.Second

	// logIndexSuffix names the index beside the transcript.
	logIndexSuffix = ".times"

	// logIndexMagic starts an index file; the run follows it.
	logIndexMagic = "vmlogtm1"

	// logRecordSize is the size of the index header and of each record.
	logRecordSize = 16
)

// logTime is one record of the index: the transcript had grown to end bytes
// at the time at. The records rise in both, so a line arrived at the time of
// the first record that reaches the line's end.
type logTime struct {
	end int64
	at  time.Time
}

// serialLog is a machine's serial transcript with the index of when its bytes
// arrived. The transcript holds no time, so the index is written while the
// machine runs and kept on disk beside it. The zero value is ready to use.
//
// mu is taken after a qemuInstance's lock and never before it.
type serialLog struct {
	mu sync.Mutex

	// path is the transcript the fields below describe; empty until the
	// index was loaded or begun.
	path string

	// run identifies the start of the machine that wrote the transcript.
	run uint64

	// records is the number of index records and last is the newest.
	records int64
	last    logTime

	// ended is set once the process that wrote the transcript has exited.
	ended bool

	// stop ends the follow of the transcript; nil when none runs.
	stop chan struct{}
}

// begin starts a new run with an empty transcript and follows it. It is
// called before QEMU starts. QEMU empties its logfile when it opens it;
// emptying it here first keeps a read in between from taking the lines of the
// earlier run for the new one's. warn is given the first failure of the follow.
func (l *serialLog) begin(path string, warn func(error)) error {
	if path == "" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	// The index is the first file of a start whose work directory is gone.
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return &WrappedError{Msg: "failed to create instance work directory", Err: err}
	}
	if err := l.load(path); err != nil {
		return err
	}
	if err := os.Truncate(path, 0); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return &WrappedError{Msg: "failed to empty serial transcript", Err: err}
	}
	if err := l.reset(path); err != nil {
		return err
	}
	l.ended = false
	l.endFollow()
	l.startFollow(warn)
	return nil
}

// adopt follows the transcript of a running machine that was not started by
// begin. It does nothing once the transcript is followed or its machine exited.
func (l *serialLog) adopt(path string, warn func(error)) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.stop != nil || l.ended {
		return nil
	}
	if err := l.load(path); err != nil {
		return err
	}
	l.startFollow(warn)
	return nil
}

// followed reports whether adopt has nothing left to do.
func (l *serialLog) followed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stop != nil || l.ended
}

// finish records what the machine wrote last and ends the follow. It is
// called once the process has exited.
func (l *serialLog) finish(path string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.ended = true
	l.endFollow()
	if path == "" {
		return nil
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return l.look(path)
}

func (l *serialLog) endFollow() {
	if l.stop != nil {
		close(l.stop)
		l.stop = nil
	}
}

func (l *serialLog) startFollow(warn func(error)) {
	stop := make(chan struct{})
	l.stop = stop
	path := l.path
	go func() {
		ticker := time.NewTicker(logTimeStep)
		defer ticker.Stop()
		warned := false
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			l.mu.Lock()
			if l.stop != stop {
				l.mu.Unlock()
				return
			}
			err := l.look(path)
			l.mu.Unlock()
			if err != nil && !warned {
				warned = true
				warn(err)
			}
		}
	}()
}

// load takes the state of the index on disk, and begins one when there is
// none that can be read. l.mu is held.
func (l *serialLog) load(path string) error {
	if l.path == path {
		return nil
	}
	f, err := os.Open(path + logIndexSuffix)
	if errors.Is(err, fs.ErrNotExist) {
		return l.reset(path)
	}
	if err != nil {
		return &WrappedError{Msg: "failed to open serial transcript index", Err: err}
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return &WrappedError{Msg: "failed to read serial transcript index", Err: err}
	}
	var header [logRecordSize]byte
	if _, err := f.ReadAt(header[:], 0); err != nil || string(header[:len(logIndexMagic)]) != logIndexMagic {
		return l.reset(path)
	}
	// A record cut short by a crash is not counted, and is written over.
	records := info.Size()/logRecordSize - 1
	var last logTime
	if records > 0 {
		if last, err = readLogTime(f, records-1); err != nil {
			return err
		}
	}
	l.path = path
	l.run = binary.BigEndian.Uint64(header[len(logIndexMagic):])
	l.records, l.last = records, last
	return nil
}

// reset begins a new run with an empty index. l.mu is held.
func (l *serialLog) reset(path string) error {
	run := max(uint64(time.Now().UnixNano()), l.run+1)
	header := binary.BigEndian.AppendUint64([]byte(logIndexMagic), run)
	if err := os.WriteFile(path+logIndexSuffix, header, 0o600); err != nil {
		return &WrappedError{Msg: "failed to begin serial transcript index", Err: err}
	}
	l.path, l.run = path, run
	l.records, l.last = 0, logTime{}
	return nil
}

// look records how far the transcript has grown. Growth within logTimeStep of
// the newest record extends that record, so the index gains at most one record
// a step and no line's time changes. A transcript that shrank has lost the
// lines the index describes, so a new run begins. l.mu is held.
func (l *serialLog) look(path string) error {
	if err := l.load(path); err != nil {
		return err
	}
	var size int64
	info, err := os.Stat(path)
	switch {
	case err == nil && !info.Mode().IsRegular():
		return &WrappedError{Msg: "failed to read serial transcript", Err: &MessageError{Msg: "not a regular file"}}
	case err == nil:
		size = info.Size()
	case !errors.Is(err, fs.ErrNotExist):
		return &WrappedError{Msg: "failed to read serial transcript", Err: err}
	}
	if size < l.last.end {
		if err := l.reset(path); err != nil {
			return err
		}
	}
	if size == l.last.end {
		return nil
	}

	next, slot := logTime{end: size, at: time.Now()}, l.records
	if l.records > 0 && next.at.Sub(l.last.at) < logTimeStep {
		// This also covers a clock that was set back: times never fall.
		next.at = l.last.at
		slot--
	}
	if err := writeLogTime(path+logIndexSuffix, slot, next); err != nil {
		return err
	}
	l.records, l.last = slot+1, next
	return nil
}

func writeLogTime(indexPath string, slot int64, rec logTime) error {
	f, err := os.OpenFile(indexPath, os.O_WRONLY, 0)
	if err != nil {
		return &WrappedError{Msg: "failed to open serial transcript index", Err: err}
	}
	var buf [logRecordSize]byte
	binary.BigEndian.PutUint64(buf[:8], uint64(rec.end))
	binary.BigEndian.PutUint64(buf[8:], uint64(rec.at.UnixNano()))
	_, err = f.WriteAt(buf[:], (slot+1)*logRecordSize)
	if err = errors.Join(err, f.Close()); err != nil {
		return &WrappedError{Msg: "failed to write serial transcript index", Err: err}
	}
	return nil
}

func readLogTime(f *os.File, slot int64) (logTime, error) {
	var buf [logRecordSize]byte
	if _, err := f.ReadAt(buf[:], (slot+1)*logRecordSize); err != nil {
		return logTime{}, &WrappedError{Msg: "failed to read serial transcript index", Err: err}
	}
	return logTime{
		end: int64(binary.BigEndian.Uint64(buf[:8])),
		at:  time.Unix(0, int64(binary.BigEndian.Uint64(buf[8:]))),
	}, nil
}

// logTimes reads an index that holds records records.
type logTimes struct {
	f       *os.File
	records int64
}

// first returns the slot of the first record that match holds for, or the
// number of records. Once match holds, it holds for every later record.
func (t logTimes) first(match func(logTime) bool) (int64, error) {
	var failed error
	slot := sort.Search(int(t.records), func(i int) bool {
		if failed != nil {
			return true
		}
		rec, err := readLogTime(t.f, int64(i))
		if err != nil {
			failed = err
			return true
		}
		return match(rec)
	})
	return int64(slot), failed
}

// endBefore returns how far the transcript had grown before the first record
// that match holds for.
func (t logTimes) endBefore(match func(logTime) bool) (int64, error) {
	slot, err := t.first(match)
	if err != nil || slot == 0 {
		return 0, err
	}
	rec, err := readLogTime(t.f, slot-1)
	return rec.end, err
}
