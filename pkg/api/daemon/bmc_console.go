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

package daemon

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"sync"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const (
	// consoleReadBuffer is the buffer one console read fills. A console
	// packet is well under it, and a read drops what does not fit.
	consoleReadBuffer = 64 * 1024

	// consoleAuditTimeout bounds the write of one audit record, so that an
	// audit service that does not answer cannot hold a machine's console.
	consoleAuditTimeout = 10 * time.Second

	consoleActionOpen  = "bmc_console_open"
	consoleActionClose = "bmc_console_close"
)

// The reasons a console session ended, as its close record names them.
const (
	consoleEndedByCaller     = "the caller closed the console"
	consoleEndedByStream     = "the caller's stream ended"
	consoleEndedByController = "the controller closed the console"
	consoleEndedByFailure    = "the console failed"
	consoleNeverOpened       = "the console did not open"
)

// BMCConsoleOpener opens the serial console of a profile's machine. It calls
// admit with the controller's address before it contacts the controller, and an
// error of admit ends the call with nothing sent.
type BMCConsoleOpener interface {
	OpenConsole(ctx context.Context, profileID uint64, admit func(address string) error) (bmc.Console, error)
}

// ConsoleAuditRecorder writes an audit record and returns once it is stored.
type ConsoleAuditRecorder interface {
	Record(ctx context.Context, event *iamsdk.AuditEvent) (string, error)
}

// ErrConsoleAuditUnavailable indicates that a console was refused because the
// daemon has no audit service to record it.
type ErrConsoleAuditUnavailable struct{}

func (ErrConsoleAuditUnavailable) Error() string {
	return "daemon: the console is refused: no audit service is configured"
}

// ErrConsoleAuditRecord indicates that an audit record of a console session
// could not be written.
type ErrConsoleAuditRecord struct {
	Action string
	Cause  error
}

func (e ErrConsoleAuditRecord) Error() string {
	return "daemon: the audit record " + e.Action + " could not be written"
}

func (e ErrConsoleAuditRecord) Unwrap() error { return e.Cause }

// ErrConsoleFirstMessage indicates that the first message of a console stream
// did not name the machine, or that a later one did.
type ErrConsoleFirstMessage struct{}

func (ErrConsoleFirstMessage) Error() string {
	return "daemon: the first message of a console names the profile, and later ones carry input"
}

// SetConsole wires the console opener and the audit service that records each
// session. Without an audit service every console is refused.
func (s *BMCGRPCService) SetConsole(opener BMCConsoleOpener, audit ConsoleAuditRecorder) {
	s.console = opener
	s.consoleAudit = audit
}

// AttachConsole carries the serial console of one machine: the output of the
// machine to the caller, and the caller's input and serial breaks to the
// machine. Each session has an audit record at its open, written before the
// controller is contacted, and one at its close.
func (s *BMCGRPCService) AttachConsole(stream grpc.BidiStreamingServer[platformv1.BMCConsoleInput, platformv1.BMCConsoleOutput]) error {
	ctx := stream.Context()
	if err := s.authorizeSystemTenant(ctx, "attach_console"); err != nil {
		return err
	}
	if s.console == nil {
		return bmcNotConfigured(ErrBMCServiceNotConfigured{})
	}
	first, err := stream.Recv()
	if errors.Is(err, io.EOF) {
		return status.Error(codes.InvalidArgument, ErrConsoleFirstMessage{}.Error())
	}
	if err != nil {
		return err
	}
	if _, ok := first.GetInput().(*platformv1.BMCConsoleInput_ProfileId); !ok {
		return status.Error(codes.InvalidArgument, ErrConsoleFirstMessage{}.Error())
	}
	if first.GetProfileId() == 0 {
		return status.Error(codes.InvalidArgument, ErrInvalidProfileID{}.Error())
	}

	session := &consoleSession{
		stream: stream,
		audit:  s.consoleAudit,
		logger: s.logger,
		event:  consoleAuditEvent(ctx, first.GetProfileId()),
	}
	console, err := s.console.OpenConsole(ctx, first.GetProfileId(), session.recordOpen)
	if err != nil {
		if session.recorded {
			err = errors.Join(err, session.recordClose(consoleNeverOpened))
		}
		return s.toGRPCError("attach_console", err)
	}
	session.console = console
	reason, err := session.run()
	if auditErr := session.recordClose(reason); err == nil {
		err = auditErr
	}
	// The end of the stream and a refused message have their status already.
	// An audit record's cause can have one too, which is not the caller's.
	var auditErr ErrConsoleAuditRecord
	if _, ok := status.FromError(err); ok && !errors.As(err, &auditErr) {
		return err
	}
	return s.toGRPCError("attach_console", err)
}

// consoleSession is one open console and what its audit records say.
type consoleSession struct {
	stream  grpc.BidiStreamingServer[platformv1.BMCConsoleInput, platformv1.BMCConsoleOutput]
	console bmc.Console
	audit   ConsoleAuditRecorder
	logger  *slog.Logger
	// event is what the open and the close record have in common.
	event iamsdk.AuditEvent
	// recorded is true once the open record is written.
	recorded bool

	// bytesOut belongs to the goroutine of the call. A write to the machine
	// holds mu, and the output that acknowledges it must not wait for it.
	bytesOut uint64

	// mu guards the fields below, which the input goroutine writes.
	mu        sync.Mutex
	bytesIn   uint64
	endReason string
	endErr    error
}

// end keeps the first reason the session ended for, and closes the console,
// which unblocks the read of its output.
func (c *consoleSession) end(reason string, err error) {
	c.mu.Lock()
	if c.endReason == "" {
		c.endReason, c.endErr = reason, err
	}
	c.mu.Unlock()
	if err := c.console.Close(); err != nil {
		c.logger.Warn("bmc grpc: console close failed", slog.String("error", err.Error()))
	}
}

// run carries the session until one side ends it, and returns why it ended.
func (c *consoleSession) run() (reason string, err error) {
	// The empty output says that the console is open.
	if err := c.stream.Send(&platformv1.BMCConsoleOutput{}); err != nil {
		c.end(consoleEndedByStream, err)
	} else {
		go c.carryInput()
		c.carryOutput()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.endReason, c.endErr
}

// carryOutput sends the machine's output to the caller until the console or
// the stream ends.
func (c *consoleSession) carryOutput() {
	buf := make([]byte, consoleReadBuffer)
	for {
		n, err := c.console.Read(buf)
		if n > 0 {
			if sendErr := c.stream.Send(&platformv1.BMCConsoleOutput{Data: buf[:n]}); sendErr != nil {
				c.end(consoleEndedByStream, sendErr)
				return
			}
			c.bytesOut += uint64(n)
		}
		switch {
		case err == nil:
			continue
		case c.stream.Context().Err() != nil:
			// The end of the stream's context closes the console too.
			c.end(consoleEndedByStream, status.FromContextError(c.stream.Context().Err()).Err())
		case errors.Is(err, io.EOF):
			c.end(consoleEndedByController, nil)
		default:
			c.end(consoleEndedByFailure, err)
		}
		return
	}
}

// carryInput sends the caller's input to the machine until the stream or the
// console ends. It ends with the call, which ends the stream's receive.
func (c *consoleSession) carryInput() {
	for {
		in, err := c.stream.Recv()
		if errors.Is(err, io.EOF) {
			c.end(consoleEndedByCaller, nil)
			return
		}
		if err != nil {
			c.end(consoleEndedByStream, err)
			return
		}
		if in.GetInput() == nil {
			continue
		}
		if _, ok := in.GetInput().(*platformv1.BMCConsoleInput_ProfileId); ok {
			c.end(consoleEndedByFailure, status.Error(codes.InvalidArgument, ErrConsoleFirstMessage{}.Error()))
			return
		}
		if err := c.write(in); err != nil {
			c.end(consoleEndedByFailure, err)
			return
		}
	}
}

// write sends one input message to the machine. The count changes under the
// lock of the write, so the close record never misses input that was sent.
func (c *consoleSession) write(in *platformv1.BMCConsoleInput) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.endReason != "" {
		return nil
	}
	var err error
	if in.GetSerialBreak() {
		err = c.console.SendBreak()
	} else if len(in.GetData()) > 0 {
		var n int
		n, err = c.console.Write(in.GetData())
		c.bytesIn += uint64(n)
	}
	if err != nil {
		// A failed write closes the console, so the reason is kept before
		// the output side sees the close.
		c.endReason, c.endErr = consoleEndedByFailure, err
	}
	return err
}

// recordOpen writes the open record. The console is refused when it fails.
func (c *consoleSession) recordOpen(address string) error {
	c.event.Resource.Name = address
	event := c.event
	event.Action = consoleActionOpen
	event.Message = "serial console opened"
	if err := c.record(&event); err != nil {
		return err
	}
	c.recorded = true
	return nil
}

// recordClose writes the close record: why the session ended and how many
// bytes it carried each way, never the text.
func (c *consoleSession) recordClose(reason string) error {
	event := c.event
	event.Action = consoleActionClose
	event.Message = "serial console closed"
	if reason == consoleNeverOpened || reason == consoleEndedByFailure {
		event.Outcome = iamsdk.AuditOutcomeFailure
	}
	c.mu.Lock()
	event.Details = map[string]any{
		"caller_tenant":         c.event.Details["caller_tenant"],
		"reason":                reason,
		"bytes_to_machine":      c.bytesIn,
		"bytes_from_controller": c.bytesOut,
	}
	c.mu.Unlock()
	err := c.record(&event)
	if err != nil {
		c.logger.Error("bmc grpc: console close record failed",
			slog.String("session", event.CorrelationID),
			slog.String("reason", reason),
			slog.String("error", errors.Unwrap(err).Error()))
	}
	return err
}

// record writes one audit record. It does not depend on the caller's stream,
// which has often ended when the close is recorded.
func (c *consoleSession) record(event *iamsdk.AuditEvent) error {
	if c.audit == nil {
		return ErrConsoleAuditRecord{Action: event.Action, Cause: ErrConsoleAuditUnavailable{}}
	}
	event.Timestamp = time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.stream.Context()), consoleAuditTimeout)
	defer cancel()
	if _, err := c.audit.Record(ctx, event); err != nil {
		return ErrConsoleAuditRecord{Action: event.Action, Cause: err}
	}
	return nil
}

// consoleAuditEvent returns what both records of a session say: the caller,
// the machine, and an ID that links the two.
func consoleAuditEvent(ctx context.Context, profileID uint64) iamsdk.AuditEvent {
	actor, tenant := consoleCaller(ctx)
	return iamsdk.AuditEvent{
		EventType:     iamsdk.AuditEventTypeAdmin,
		Outcome:       iamsdk.AuditOutcomeSuccess,
		Actor:         actor,
		Resource:      &iamsdk.AuditResource{ID: strconv.FormatUint(profileID, 10), Type: "bmc_profile"},
		Context:       &iamsdk.AuditContext{Service: "platformd"},
		CorrelationID: rand.Text(),
		Details:       map[string]any{"caller_tenant": tenant},
	}
}

// consoleCaller names the caller for the audit records: the subject of its
// token or certificate, or the user ID of a process on this host, which has
// neither.
func consoleCaller(ctx context.Context) (actor *iamsdk.AuditActor, tenant string) {
	tenant, isToken, _ := tokenCaller(ctx)
	if !isToken {
		tenant, _ = certCallerTenant(ctx)
	}
	actor = &iamsdk.AuditActor{ID: callerSubject(ctx), Type: "user"}
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		actor.IPAddress = p.Addr.String()
	}
	if actor.ID != "" {
		return actor, tenant
	}
	actor.Type = "system"
	actor.ID = "platformd host"
	if creds, ok := peercred.UnixCredentialsFromContext(ctx); ok {
		actor.ID = "uid:" + strconv.FormatUint(uint64(creds.UID), 10)
	}
	return actor, tenant
}
