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

package container

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
)

// LogPageRequest asks for one page of a container's log. The backend keeps no
// time for a line, so Until is refused, and Since is part of what a cursor
// belongs to.
type LogPageRequest struct {
	compute.VMLogRequest

	// Stdout and Stderr choose the outputs to read, at least one.
	Stdout bool
	Stderr bool

	// All gives every line there is when the read starts in one page, however
	// many they are. No bound over several pages can do that: a cursor has a
	// place in each output, and an output that grows is read before the next.
	All bool
}

// openLog reads what a container has written, since the given time when it is
// set. The stream and the pages both read through it.
func (o *Orchestrator) openLog(ctx context.Context, c *Container, follow bool, since time.Time) (*PodmanContainerLogs, error) {
	var from *time.Time
	if !since.IsZero() {
		from = &since
	}
	logs, err := o.podman.GetContainerLogs(ctx, c.ID, follow, from)
	if err != nil {
		return nil, NewContainerError(c.ID, c.Name, "logs", err)
	}
	return logs, nil
}

// ReadLogs reads one page of a container's log: the lines of stdout and then
// those of stderr, as Logs gives them. The entries carry no time, because the
// backend does not know when a line arrived.
func (o *Orchestrator) ReadLogs(ctx context.Context, id string, req LogPageRequest) (*compute.VMLogPage, error) {
	if o.closed.Load() {
		return nil, ErrOrchestratorClosed
	}
	if id == "" {
		return nil, ErrInvalidContainerID
	}
	lines, err := compute.LogPageLines(req.Lines)
	if err != nil {
		return nil, err
	}
	if !req.Stdout && !req.Stderr {
		return nil, invalidLogRequest("stdout, stderr or both must be chosen")
	}
	if !req.Until.IsZero() {
		return nil, invalidLogRequest("a container's log has no line times to compare until with")
	}
	c, err := o.getContainer(id)
	if err != nil {
		return nil, err
	}

	// The backend is asked for the state, since a container also ends without
	// a Stop, and before the log is read, so the log of one that ended is
	// complete.
	state, err := o.podman.InspectContainer(ctx, c.ID)
	if err != nil {
		return nil, NewContainerError(c.ID, c.Name, "logs", err)
	}
	logs, err := o.openLog(ctx, c, false, req.Since)
	if err != nil {
		return nil, err
	}

	start := newLogPosition(state, req)
	pos := start
	if req.Cursor != "" {
		if pos, err = decodeLogPosition(req.Cursor); err != nil {
			return nil, err
		}
		if pos.choice != start.choice || pos.since != start.since {
			return nil, invalidLogRequest("the cursor belongs to another choice of stdout, stderr and since")
		}
	}

	out := &logOutput{source: c.ID, final: logEnded(state), all: req.All, lines: lines, page: &compute.VMLogPage{Entries: []compute.LogEntry{}}}
	stdout, stderr := logs.Stdout, logs.Stderr
	if !req.Stdout {
		stdout = nil
	}
	if !req.Stderr {
		stderr = nil
	}
	if pos.run != start.run || pos.stdout > uint64(len(stdout)) || pos.stderr > uint64(len(stderr)) {
		return nil, &compute.LogPositionGoneError{Oldest: start.encode()}
	}
	if !out.atLineStart(stdout, pos.stdout) || !out.atLineStart(stderr, pos.stderr) {
		return nil, invalidLogRequest("the cursor is not at the start of a line")
	}
	out.page.End = out.cut(stdout, &pos.stdout) && out.cut(stderr, &pos.stderr)
	out.page.NextCursor = pos.encode()
	return out.page, nil
}

// logEnded reports whether a container writes no more, so that a last line
// without its end is whole.
func logEnded(c *PodmanContainer) bool {
	switch mapPodmanState(c.State) {
	case StateStopped, StateExited, StateDead:
		return true
	default:
		return false
	}
}

// logOutput collects a page from the outputs of a container.
type logOutput struct {
	source string
	final  bool
	all    bool
	lines  int
	used   int
	page   *compute.VMLogPage
}

// atLineStart reports whether a line of data starts at pos, or the log ended
// there.
func (o *logOutput) atLineStart(data []byte, pos uint64) bool {
	return pos == 0 || data[pos-1] == '\n' || (o.final && pos == uint64(len(data)))
}

// cut adds the lines of data from pos on and moves pos after them. It reports
// whether the page took every line there is now.
func (o *logOutput) cut(data []byte, pos *uint64) bool {
	for rest := data[*pos:]; len(rest) > 0; rest = data[*pos:] {
		size := bytes.IndexByte(rest, '\n') + 1
		if size == 0 {
			if !o.final {
				return true
			}
			size = len(rest)
		}
		if !o.all && (len(o.page.Entries) == o.lines || (o.used > 0 && o.used+size > compute.MaxLogPageBytes)) {
			return false
		}
		o.used += size
		*pos += uint64(size)
		o.page.Entries = append(o.page.Entries, compute.LogEntry{
			Level:   "INFO",
			Message: string(bytes.TrimRight(bytes.TrimSuffix(rest[:size], []byte{'\n'}), "\r")),
			Source:  o.source,
		})
	}
	return true
}

// logPosition is what a cursor holds. A container has two outputs that grow
// on their own, so it has a place in each, which a machine's cursor has not.
type logPosition struct {
	// run is the start of the container the log belongs to.
	run uint64

	// since is the time the log was read from, in nanoseconds; 0 is its start.
	since uint64

	stdout, stderr uint64

	// choice has a bit for each output that is read.
	choice uint8
}

const (
	logChoiceStdout = 1 << iota
	logChoiceStderr
)

// newLogPosition returns the start of the log that req reads.
func newLogPosition(c *PodmanContainer, req LogPageRequest) logPosition {
	started := c.CreatedAt
	if c.StartedAt != nil {
		started = *c.StartedAt
	}
	p := logPosition{run: uint64(started.UnixNano())}
	if !req.Since.IsZero() {
		p.since = uint64(req.Since.UnixNano())
	}
	if req.Stdout {
		p.choice |= logChoiceStdout
	}
	if req.Stderr {
		p.choice |= logChoiceStderr
	}
	return p
}

func (p logPosition) encode() string {
	// A fixed-size value written to memory cannot fail.
	buf, _ := binary.Append(nil, binary.BigEndian, []uint64{p.run, p.since, p.stdout, p.stderr})
	return base64.RawURLEncoding.EncodeToString(append(buf, p.choice))
}

func decodeLogPosition(cursor string) (logPosition, error) {
	var at [4]uint64
	buf, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(buf) != binary.Size(at)+1 {
		return logPosition{}, invalidLogRequest("the cursor is not one a read returned")
	}
	if _, err := binary.Decode(buf, binary.BigEndian, &at); err != nil {
		return logPosition{}, invalidLogRequest("the cursor is not one a read returned")
	}
	return logPosition{run: at[0], since: at[1], stdout: at[2], stderr: at[3], choice: buf[len(buf)-1]}, nil
}

func invalidLogRequest(msg string) error {
	return &compute.SentinelCauseError{Sentinel: compute.ErrInvalidLogRequest, Cause: &compute.MessageError{Msg: msg}}
}
