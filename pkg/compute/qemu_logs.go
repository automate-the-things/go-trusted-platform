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
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/digitalocean/go-qemu/qmp"
)

// followPollInterval is how often the serial transcript is polled for growth
// during a follow.
var followPollInterval = 200 * time.Millisecond

// subscribeVMLifecycleEvents subscribes to the instance's QMP events and
// invokes emit for each. It is a seam so tests can feed synthetic lifecycle
// events without a real VM.
var subscribeVMLifecycleEvents = defaultSubscribeVMLifecycleEvents

// serialLogPath returns the on-disk serial transcript path for an instance,
// or "" for one without a work directory. It must match the SerialLogFile
// configured on the QEMU VM at boot.
func serialLogPath(inst *qemuInstance) string {
	if inst == nil || inst.instance == nil || inst.instance.Config == nil || inst.instance.Config.WorkDir == "" {
		return ""
	}
	return filepath.Join(inst.instance.Config.WorkDir, "serial.log")
}

// StreamVMLogs streams a VM's serial transcript and (when following) QMP
// lifecycle events. Guest-application logs are out of scope: surfacing them
// would require an in-guest agent (QGA) which the platform does not deploy.
//
// The backlog is what the serial transcript holds at the call (optionally
// limited to the last opts.TailLines lines). When opts.Follow is set the method
// then tails the transcript for new lines and surfaces QMP lifecycle events
// (start/stop/shutdown/reset) as synthetic entries, until the context is
// canceled or sink returns an error. The lines and their times come from the
// reader of ReadVMLogs, so the stream and the pages give the same entries.
func (o *QEMUOrchestrator) StreamVMLogs(ctx context.Context, instanceID string, opts VMLogOptions, sink VMLogSink) error {
	if instanceID == "" {
		return ErrInvalidInstanceID
	}
	if sink == nil {
		return &MessageError{Msg: "log sink is required"}
	}
	src, err := o.openVMLog(instanceID)
	if err != nil {
		return err
	}

	span, err := src.tail(opts.TailLines)
	if errors.Is(err, fs.ErrNotExist) && opts.Follow {
		// Following a not-yet-created transcript: start with its first line.
		span, err = logSpan{lines: maxLogPageLines}, nil
	}
	if err != nil {
		return vmLogError(err)
	}
	span.since = opts.Since
	if span.limit > 0 {
		var refused error
		span, refused, err = src.stream(ctx, span, sink)
		if refused != nil {
			return refused
		}
		// A follow goes on with the new run when the machine is started again.
		if err != nil && (!opts.Follow || !errors.Is(err, ErrLogPositionGone)) {
			return vmLogError(err)
		}
	}
	if !opts.Follow {
		// A canceled backlog is not the whole of it.
		return ctx.Err()
	}
	span.limit = 0
	return o.followVMLogs(ctx, src, span, sink)
}

// stream gives the lines of span to sink, a page at a time, until none are
// left or ctx is canceled. It returns the span that is left, the error sink
// refused an entry with, and the error of a failed read.
func (s *vmLogSource) stream(ctx context.Context, span logSpan, sink VMLogSink) (left logSpan, refused, err error) {
	for ctx.Err() == nil {
		part, err := s.read(span)
		if err != nil {
			return span, nil, err
		}
		for _, entry := range part.entries {
			if err := sink(entry); err != nil {
				return span, err, nil
			}
		}
		span.run, span.from = part.run, part.next
		if part.end {
			break
		}
	}
	return span, nil, nil
}

// followVMLogs tails the serial transcript and multiplexes QMP lifecycle
// events onto the single sink goroutine. All sink calls happen here so the
// sink need not be concurrency-safe.
func (o *QEMUOrchestrator) followVMLogs(ctx context.Context, src *vmLogSource, span logSpan, sink VMLogSink) error {
	inst := src.inst
	eventCh := make(chan LogEntry, 64)
	// QMP lifecycle events are best-effort; a subscription failure must not
	// abort the serial tail.
	if err := subscribeVMLifecycleEvents(ctx, o, inst, func(e LogEntry) {
		select {
		case eventCh <- e:
		case <-ctx.Done():
		}
	}); err != nil {
		o.logger.Warnf("VM logs: QMP event subscription unavailable for %s: %v", inst.instance.ID, err)
	}

	ticker := time.NewTicker(followPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-eventCh:
			if err := sink(e); err != nil {
				return err
			}
		case <-ticker.C:
			var refused, err error
			span, refused, err = src.stream(ctx, span, sink)
			if refused != nil {
				return refused
			}
			switch {
			case err == nil, errors.Is(err, fs.ErrNotExist):
			case errors.Is(err, ErrLogPositionGone):
				// The machine was started again: go on with its new run.
				span.run, span.from = 0, 0
			default:
				o.logger.Warnf("VM logs: serial tail error for %s: %v", inst.instance.ID, err)
			}
		}
	}
}

// defaultSubscribeVMLifecycleEvents connects the instance's QMP monitor and
// forwards lifecycle events as synthetic log entries.
func defaultSubscribeVMLifecycleEvents(ctx context.Context, o *QEMUOrchestrator, inst *qemuInstance, emit func(LogEntry)) error {
	mon := inst.vm.Monitor()
	if mon == nil || !mon.IsConnected() {
		if err := inst.vm.ConnectMonitor(ctx); err != nil {
			return &WrappedError{Msg: "failed to connect QMP monitor", Err: err}
		}
		mon = inst.vm.Monitor()
	}
	return mon.SubscribeEvents(ctx, func(ev qmp.Event) {
		emit(LogEntry{
			Timestamp: time.Now(),
			Level:     "EVENT",
			Message:   "qmp event: " + ev.Event,
			Source:    "qmp",
		})
	})
}
