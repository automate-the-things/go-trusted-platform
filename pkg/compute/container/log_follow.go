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
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/podman"
)

const (
	// logFollowInterval is the time between two looks at a followed log.
	logFollowInterval = 500 * time.Millisecond

	// logIdleMargin is how far before the last look a write still counts as
	// new, since a file's time is coarser than the clock.
	logIdleMargin = time.Second
)

// logFollower reads the log of a container and then what is added to it, until
// the container ends, starts again or the context is done. It gives whole
// lines, so a line of one output does not land inside one of the other. Read
// does the waiting, so there is no goroutine to end.
type logFollower struct {
	ctx  context.Context
	o    *Orchestrator
	c    *Container
	opts LogOptions

	// started is the start of the container the log belongs to.
	started *time.Time

	// looked is the time of the last look, zero before the first.
	looked time.Time

	stdout, stderr int
	pending        []byte
	ended          bool
}

var _ io.ReadCloser = (*logFollower)(nil)

// followLog opens a followed log. What is there already is read at once, so a
// log that cannot be read fails here.
func (o *Orchestrator) followLog(ctx context.Context, c *Container, opts LogOptions, tail int) (io.ReadCloser, error) {
	f := &logFollower{ctx: ctx, o: o, c: c, opts: opts}
	if err := f.look(); err != nil {
		return nil, err
	}
	f.pending = lastLines(f.pending, tail)
	return f, nil
}

// Read implements io.Reader.
func (f *logFollower) Read(p []byte) (int, error) {
	for len(f.pending) == 0 {
		if f.ended {
			return 0, io.EOF
		}
		wait := time.NewTimer(logFollowInterval)
		select {
		case <-f.ctx.Done():
			wait.Stop()
			return 0, f.ctx.Err()
		case <-wait.C:
		}
		if err := f.look(); err != nil {
			return 0, err
		}
	}
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}

// Close implements io.Closer. Nothing is held open between two looks.
func (f *logFollower) Close() error { return nil }

// look takes what was added to the log since the last look.
func (f *logFollower) look() error {
	first, now := f.looked.IsZero(), time.Now()

	// The state is asked for before the log is read, so the log of a container
	// that ended is complete.
	state, err := f.o.podman.InspectContainer(f.ctx, f.c.ID)
	if err != nil {
		if !first && (errors.Is(err, podman.ErrContainerNotFound) || errors.Is(err, ErrContainerNotFound)) {
			f.ended = true // it was removed, and its log with it
			return nil
		}
		return NewContainerError(f.c.ID, f.c.Name, "logs", err)
	}
	if f.started != nil && (state.StartedAt == nil || !state.StartedAt.Equal(*f.started)) {
		f.ended = true
		return nil
	}
	f.started = state.StartedAt
	final := logEnded(state)

	if !first && !final {
		added, err := f.o.openLog(f.ctx, f.c, true, f.looked.Add(-logIdleMargin))
		if err != nil {
			return err
		}
		if len(added.Stdout) == 0 && len(added.Stderr) == 0 {
			f.looked = now
			return nil
		}
	}
	logs, err := f.o.openLog(f.ctx, f.c, true, time.Time{})
	if err != nil {
		return err
	}
	if first && !f.opts.Since.IsZero() {
		recent, err := f.o.openLog(f.ctx, f.c, true, f.opts.Since)
		if err != nil {
			return err
		}
		f.stdout = max(0, len(logs.Stdout)-len(recent.Stdout))
		f.stderr = max(0, len(logs.Stderr)-len(recent.Stderr))
	}
	f.looked = now

	if f.stdout > len(logs.Stdout) || f.stderr > len(logs.Stderr) {
		f.ended = true // a new start has begun another log
		return nil
	}
	if f.opts.Stdout {
		f.pending = append(f.pending, newLines(logs.Stdout, &f.stdout, final)...)
	}
	if f.opts.Stderr {
		f.pending = append(f.pending, newLines(logs.Stderr, &f.stderr, final)...)
	}
	f.ended = final
	return nil
}

// newLines gives the whole lines of data from pos on and moves pos after them.
// A last line without its end is whole when the log is final.
func newLines(data []byte, pos *int, final bool) []byte {
	rest := data[*pos:]
	if !final {
		rest = rest[:bytes.LastIndexByte(rest, '\n')+1]
	}
	*pos += len(rest)
	if final && len(rest) > 0 && rest[len(rest)-1] != '\n' {
		rest = append(bytes.Clone(rest), '\n')
	}
	return rest
}

// logTail reads the number of lines LogOptions.Tail asks for; -1 is all.
func logTail(tail string) (int, error) {
	if tail == "" || tail == "all" {
		return -1, nil
	}
	n, err := strconv.ParseUint(tail, 10, 32)
	if err != nil {
		return 0, invalidLogRequest("tail is not a number of lines or all")
	}
	return int(n), nil
}

// lastLines gives the last n lines of data, all of them when n is negative.
func lastLines(data []byte, n int) []byte {
	if n < 0 {
		return data
	}
	from := len(data)
	for ; n > 0 && from > 0; n-- {
		from = bytes.LastIndexByte(data[:from-1], '\n') + 1
	}
	return data[from:]
}
