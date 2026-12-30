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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

const (
	// defaultLogPageLines is the size of a page when the caller names none.
	defaultLogPageLines = 500

	// maxLogPageLines is the most lines a caller can ask for.
	maxLogPageLines = 5000

	// MaxLogPageBytes bounds the log bytes of a page. A single longer
	// line is given alone.
	MaxLogPageBytes = 1 << 20

	// logScanBlock is the block size of a search for a line's start or end.
	logScanBlock = 64 << 10

	// logCursorSize is a cursor's run and position.
	logCursorSize = 16
)

// LogPageLines returns the most lines a page holds when lines are asked for,
// where 0 asks for the default.
func LogPageLines(lines int) (int, error) {
	switch {
	case lines == 0:
		return defaultLogPageLines, nil
	case lines < 0 || lines > maxLogPageLines:
		return 0, invalidLogRequest(fmt.Sprintf("lines must be 1 to %d", maxLogPageLines))
	}
	return lines, nil
}

// ReadVMLogs reads one page of a machine's serial transcript. A page is read
// by position and by the times of the transcript's index, so its cost does not
// grow with the log.
func (o *QEMUOrchestrator) ReadVMLogs(ctx context.Context, instanceID string, req VMLogRequest) (*VMLogPage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lines, err := LogPageLines(req.Lines)
	if err != nil {
		return nil, err
	}
	span := logSpan{since: req.Since, until: req.Until, lines: lines}
	if req.Cursor != "" {
		if span.run, span.from, err = decodeLogCursor(req.Cursor); err != nil {
			return nil, err
		}
	}

	src, err := o.openVMLog(instanceID)
	if err != nil {
		return nil, err
	}
	part, err := src.read(span)
	if err != nil {
		return nil, vmLogError(err)
	}
	return &VMLogPage{
		Entries:    part.entries,
		NextCursor: encodeLogCursor(part.run, part.next),
		End:        part.end,
	}, nil
}

// vmLogSource is the log of one machine, as the pages and the stream read it.
type vmLogSource struct {
	inst *qemuInstance
	log  *serialLog
	path string

	// stopped reports whether the lifecycle holds the machine as stopped,
	// which is all that is known of a machine this process never ran.
	stopped func() bool
}

func (o *QEMUOrchestrator) openVMLog(instanceID string) (*vmLogSource, error) {
	if instanceID == "" {
		return nil, ErrInvalidInstanceID
	}
	o.mu.RLock()
	inst, exists := o.instances[instanceID]
	o.mu.RUnlock()
	if !exists {
		return nil, ErrInstanceNotFound
	}
	path := serialLogPath(inst)
	if path == "" {
		return nil, &SentinelCauseError{Sentinel: ErrVMLogsUnavailable, Cause: &MessageError{Msg: "instance has no work directory"}}
	}
	if err := o.adoptVMLog(instanceID, inst, path); err != nil {
		return nil, err
	}
	return &vmLogSource{inst: inst, log: &inst.logs, path: path, stopped: func() bool {
		state, err := o.lifecycle.GetState(instanceID)
		return err == nil && state == StateStopped
	}}, nil
}

// adoptVMLog follows the transcript of a machine that arrived by migration:
// no start of this orchestrator began its run. The follow ends in recordExit,
// so only a machine with a run is followed. A busy instance is left for the
// next read rather than waited on.
func (o *QEMUOrchestrator) adoptVMLog(instanceID string, inst *qemuInstance, path string) error {
	if inst.logs.followed() || !inst.mu.TryLock() {
		return nil
	}
	run := inst.run
	inst.mu.Unlock()
	if run == nil {
		return nil
	}
	return inst.logs.adopt(path, o.warnVMLog(instanceID))
}

func (o *QEMUOrchestrator) warnVMLog(instanceID string) func(error) {
	return func(err error) {
		o.logger.Warnf("VM logs: line times of %s are not recorded: %v", instanceID, err)
	}
}

// vmLogError gives a missing transcript its typed error.
func vmLogError(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return &SentinelCauseError{Sentinel: ErrVMLogsUnavailable, Cause: &MessageError{Msg: "serial transcript not found"}}
	}
	return err
}

func invalidLogRequest(msg string) error {
	return &SentinelCauseError{Sentinel: ErrInvalidLogRequest, Cause: &MessageError{Msg: msg}}
}

// encodeLogCursor gives a position in a run its opaque form.
func encodeLogCursor(run uint64, pos int64) string {
	buf := binary.BigEndian.AppendUint64(make([]byte, 0, logCursorSize), run)
	return base64.RawURLEncoding.EncodeToString(binary.BigEndian.AppendUint64(buf, uint64(pos)))
}

func decodeLogCursor(cursor string) (run uint64, pos int64, err error) {
	buf, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(buf) != logCursorSize {
		return 0, 0, invalidLogRequest("the cursor is not one a read returned")
	}
	run, pos = binary.BigEndian.Uint64(buf[:8]), int64(binary.BigEndian.Uint64(buf[8:]))
	if run == 0 || pos < 0 {
		return 0, 0, invalidLogRequest("the cursor is not one a read returned")
	}
	return run, pos, nil
}

// logSpan is the part of a log a read asks for.
type logSpan struct {
	// run and from are the position to read from. Run 0 is the start of the
	// current run.
	run  uint64
	from int64

	// limit, when not 0, is the position the read does not pass.
	limit int64

	// since and until, when set, are the first and last time of the entries.
	since, until time.Time

	// lines is the most entries to give.
	lines int
}

// logPart is what a read gives: the entries, the position after them, and
// whether the span holds no more lines now.
type logPart struct {
	entries []LogEntry
	run     uint64
	next    int64
	end     bool
}

// open looks at the transcript and opens it. final reports that its machine
// has stopped, so a last line without its end is whole. The log's lock is held.
func (s *vmLogSource) open() (f *os.File, final bool, err error) {
	// The machine is looked at first: once it has stopped, the look that
	// follows sees everything it wrote.
	final = s.log.ended || s.stopped()
	f, err = os.Open(s.path)
	if err != nil {
		return nil, false, &WrappedError{Msg: "failed to read serial transcript", Err: err}
	}
	if err := s.log.look(s.path); err != nil {
		_ = f.Close()
		return nil, false, err
	}
	return f, final, nil
}

// tail returns the span of the lines the log holds now, or of the last n of
// them when n is above 0.
func (s *vmLogSource) tail(n int) (logSpan, error) {
	s.log.mu.Lock()
	defer s.log.mu.Unlock()

	f, final, err := s.open()
	if err != nil {
		return logSpan{}, err
	}
	defer f.Close()

	span := logSpan{run: s.log.run, limit: s.log.last.end, lines: maxLogPageLines}
	if n <= 0 || span.limit == 0 {
		return span, nil
	}
	atStart, err := atLineStart(f, span.limit)
	if err != nil {
		return logSpan{}, err
	}
	// The end of the line before the first one wanted is one further back,
	// unless the last line counts without having an end of its own.
	ends := n + 1
	if final && !atStart {
		ends = n
	}
	span.from, err = afterLineEnd(f, 0, span.limit, ends)
	return span, err
}

// read gives the entries of span. It is the one reader of a transcript: a
// page is one read and the stream is a row of them. The lock is held
// throughout, so a start cannot empty the transcript under it.
func (s *vmLogSource) read(span logSpan) (*logPart, error) {
	s.log.mu.Lock()
	defer s.log.mu.Unlock()

	f, final, err := s.open()
	if err != nil {
		return nil, err
	}
	defer f.Close()

	size := s.log.last.end
	if span.run == 0 {
		span.run, span.from = s.log.run, 0
	}
	if span.run != s.log.run || span.from > size {
		return nil, &LogPositionGoneError{Oldest: encodeLogCursor(s.log.run, 0)}
	}
	if !final || span.from != size {
		atStart, err := atLineStart(f, span.from)
		if err != nil {
			return nil, err
		}
		if !atStart {
			return nil, invalidLogRequest("the cursor is not at the start of a line")
		}
	}

	index, err := os.Open(s.path + logIndexSuffix)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to open serial transcript index", Err: err}
	}
	defer index.Close()
	times := logTimes{f: index, records: s.log.records}

	if span.limit == 0 || span.limit > size {
		span.limit = size
	}
	if err := span.bound(f, times); err != nil {
		return nil, err
	}
	return span.cut(f, times, final && span.limit == size)
}

// bound narrows the span to the lines that arrived from since to until.
func (span *logSpan) bound(f *os.File, times logTimes) error {
	if !span.until.IsZero() {
		end, err := times.endBefore(func(rec logTime) bool { return rec.at.After(span.until) })
		if err != nil {
			return err
		}
		span.limit = min(span.limit, end)
	}
	if !span.since.IsZero() {
		old, err := times.endBefore(func(rec logTime) bool { return !rec.at.Before(span.since) })
		if err != nil {
			return err
		}
		// A line that began before since and ended after it is given whole.
		if old = min(old, span.limit); old > span.from {
			if span.from, err = afterLineEnd(f, span.from, old, 1); err != nil {
				return err
			}
		}
	}
	return nil
}

// cut reads the span's lines up to the bounds of a page.
func (span *logSpan) cut(f *os.File, times logTimes, final bool) (*logPart, error) {
	part := &logPart{entries: []LogEntry{}, run: span.run, next: span.from}
	if span.from >= span.limit {
		part.end = true
		return part, nil
	}
	data := make([]byte, min(span.limit-span.from, MaxLogPageBytes))
	if err := readTranscript(f, data, span.from); err != nil {
		return nil, err
	}

	slot := int64(-1)
	var arrived logTime
	for {
		if part.next < span.limit && part.next-span.from >= MaxLogPageBytes {
			return part, nil
		}
		end, whole, err := span.lineEnd(f, data, part.next, final)
		if err != nil {
			return nil, err
		}
		if !whole {
			part.end = true
			return part, nil
		}
		tooLong := end-span.from > MaxLogPageBytes
		if len(part.entries) == span.lines || (tooLong && part.next > span.from) {
			return part, nil
		}

		var line []byte
		if tooLong {
			line = make([]byte, end-part.next)
			if err := readTranscript(f, line, part.next); err != nil {
				return nil, err
			}
		} else {
			line = data[part.next-span.from : end-span.from]
		}

		if slot < 0 {
			if slot, err = times.first(func(rec logTime) bool { return rec.end >= end }); err != nil {
				return nil, err
			}
			if arrived, err = readLogTime(times.f, slot); err != nil {
				return nil, err
			}
		}
		for arrived.end < end {
			slot++
			if arrived, err = readLogTime(times.f, slot); err != nil {
				return nil, err
			}
		}
		part.next = end
		if !arrived.at.Before(span.since) {
			part.entries = append(part.entries, serialEntry(line, arrived.at))
		}
	}
}

// lineEnd returns the position after the line that starts at pos, and whether
// the line is whole: it has its end, or it is the last of a machine that
// stopped. data holds the transcript from span.from.
func (span *logSpan) lineEnd(f *os.File, data []byte, pos int64, final bool) (int64, bool, error) {
	if pos >= span.limit {
		return pos, false, nil
	}
	if i := bytes.IndexByte(data[pos-span.from:], '\n'); i >= 0 {
		return pos + int64(i) + 1, true, nil
	}
	// The line is longer than what was read: look for its end without
	// holding it.
	block := make([]byte, logScanBlock)
	for at := span.from + int64(len(data)); at < span.limit; at += int64(len(block)) {
		block = block[:min(span.limit-at, logScanBlock)]
		if err := readTranscript(f, block, at); err != nil {
			return 0, false, err
		}
		if i := bytes.IndexByte(block, '\n'); i >= 0 {
			return at + int64(i) + 1, true, nil
		}
	}
	return span.limit, final, nil
}

// serialEntry wraps a transcript line as the LogEntry that arrived at the
// given time. The line may carry its end.
func serialEntry(line []byte, arrived time.Time) LogEntry {
	return LogEntry{
		Timestamp: arrived,
		Level:     "INFO",
		Message:   string(bytes.TrimRight(bytes.TrimSuffix(line, []byte{'\n'}), "\r")),
		Source:    "serial",
	}
}

// atLineStart reports whether a line starts at pos.
func atLineStart(f *os.File, pos int64) (bool, error) {
	if pos == 0 {
		return true, nil
	}
	var before [1]byte
	if err := readTranscript(f, before[:], pos-1); err != nil {
		return false, err
	}
	return before[0] == '\n', nil
}

// afterLineEnd returns the position after the nth line end counted back from
// end, or floor when there are fewer between the two.
func afterLineEnd(f *os.File, floor, end int64, n int) (int64, error) {
	block := make([]byte, logScanBlock)
	for end > floor {
		block = block[:min(end-floor, logScanBlock)]
		end -= int64(len(block))
		if err := readTranscript(f, block, end); err != nil {
			return 0, err
		}
		for i := len(block); ; n-- {
			if i = bytes.LastIndexByte(block[:i], '\n'); i < 0 {
				break
			}
			if n == 1 {
				return end + int64(i) + 1, nil
			}
		}
	}
	return floor, nil
}

// readTranscript fills buf from the transcript at pos.
func readTranscript(f *os.File, buf []byte, pos int64) error {
	if _, err := f.ReadAt(buf, pos); err != nil {
		return &WrappedError{Msg: "failed to read serial transcript", Err: err}
	}
	return nil
}
