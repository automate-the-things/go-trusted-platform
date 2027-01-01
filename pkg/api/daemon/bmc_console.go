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
	"maps"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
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

	// consoleSendGrace bounds the wait for the last output to reach a caller
	// after the session has ended. A caller that does not read can block it.
	consoleSendGrace = time.Second

	consoleActionOpen  = "bmc_console_open"
	consoleActionClose = "bmc_console_close"
)

// The reasons a console session ended, as its close record names them.
const (
	consoleEndedByCaller     = "the caller closed the console"
	consoleEndedByStream     = "the caller's stream ended"
	consoleEndedByController = "the controller closed the console"
	consoleEndedByFailure    = "the console failed"
	consoleEndedByDaemon     = "the daemon stopped"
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

// ErrConsoleStopping indicates that a console was refused or ended because the
// daemon stops.
type ErrConsoleStopping struct{}

func (ErrConsoleStopping) Error() string {
	return "daemon: the console is not available: the daemon is stopping"
}

// ErrConsoleTeardown indicates that the controller did not confirm the end of
// a console session. Its text is fixed because it reaches the client.
type ErrConsoleTeardown struct {
	Cause error
}

func (ErrConsoleTeardown) Error() string {
	return "daemon: the console session was not closed cleanly; the controller can still hold it"
}

func (e ErrConsoleTeardown) Unwrap() error { return e.Cause }

// liveConsoles holds the console sessions that are open. The zero value is
// ready to use.
type liveConsoles struct {
	mu       sync.Mutex
	stopping bool
	open     map[*liveConsole]struct{}
}

// liveConsole is one open session: cancel ends it, and done is closed once its
// close record is written.
type liveConsole struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// begin registers a session that cancel ends. The caller calls end once the
// session has no more to record.
func (l *liveConsoles) begin(cancel context.CancelCauseFunc) (end func(), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopping {
		return nil, ErrConsoleStopping{}
	}
	session := &liveConsole{cancel: cancel, done: make(chan struct{})}
	if l.open == nil {
		l.open = make(map[*liveConsole]struct{})
	}
	l.open[session] = struct{}{}
	return func() {
		l.mu.Lock()
		delete(l.open, session)
		l.mu.Unlock()
		close(session.done)
	}, nil
}

// stop refuses new sessions, ends the open ones and waits until each is
// recorded. It gives up when ctx ends, or grace after forced closes: a forced
// stop waits behind this one, and the records need the services that are torn
// down next.
func (l *liveConsoles) stop(ctx context.Context, forced <-chan struct{}, grace time.Duration) error {
	l.mu.Lock()
	l.stopping = true
	sessions := slices.Collect(maps.Keys(l.open))
	l.mu.Unlock()
	for _, session := range sessions {
		session.cancel(ErrConsoleStopping{})
	}
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for _, session := range sessions {
			<-session.done
		}
	}()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-forced:
	}
	bound := time.NewTimer(grace)
	defer bound.Stop()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-bound.C:
		return ErrConsoleStopping{}
	}
}

// readmit accepts sessions again after a stop.
func (l *liveConsoles) readmit() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopping = false
}

// authorizeConsole admits a caller that holds bmc:console. The interceptor of
// a token's transport has checked the token for it. A client certificate
// carries no permission. A caller with neither must be root or the daemon's
// own account on this host, which hold every permission.
func authorizeConsole(ctx context.Context) error {
	if _, isToken, _ := tokenCaller(ctx); isToken {
		return nil
	}
	if _, isCert := certCallerTenant(ctx); isCert {
		return status.Error(codes.PermissionDenied, ErrConsoleNeedsToken{}.Error())
	}
	return admitUnboundCaller(ctx)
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
	if err := s.authorizeSystemTenant(stream.Context(), "attach_console"); err != nil {
		return err
	}
	if err := authorizeConsole(stream.Context()); err != nil {
		return err
	}
	if s.console == nil {
		return bmcNotConfigured(ErrBMCServiceNotConfigured{})
	}
	// The daemon's stop must end a call that still waits for its first message.
	ctx, cancel := context.WithCancelCause(stream.Context())
	defer cancel(nil)
	ended, err := s.consoles.begin(cancel)
	if err != nil {
		return status.Error(codes.Unavailable, err.Error())
	}
	defer ended()
	profileID, err := consoleProfileID(ctx, stream)
	if err != nil {
		return err
	}
	session := &consoleSession{
		ctx:    ctx,
		ended:  make(chan struct{}),
		stream: stream,
		audit:  s.consoleAudit,
		logger: s.logger,
		event:  consoleAuditEvent(ctx, profileID),
	}
	console, err := s.console.OpenConsole(ctx, profileID, session.recordOpen)
	if err != nil {
		if session.recorded {
			err = errors.Join(err, session.recordClose(consoleNeverOpened, nil))
		}
		if ctx.Err() != nil {
			_, err = consoleContextEnd(ctx)
			return err
		}
		return s.toGRPCError("attach_console", err)
	}
	session.closeConsole = sync.OnceValue(console.Close)
	session.console = console
	reason, err := session.run()
	closeErr := session.closeConsole()
	if auditErr := session.recordClose(reason, closeErr); err == nil {
		err = auditErr
	}
	// The end of the stream and a refused message have their status already.
	// An audit record's cause can have one too, which is not the caller's.
	var auditErr ErrConsoleAuditRecord
	if _, ok := status.FromError(err); !ok || errors.As(err, &auditErr) {
		err = s.toGRPCError("attach_console", err)
	}
	if closeErr == nil {
		return err
	}
	teardown := ErrConsoleTeardown{Cause: closeErr}
	s.logger.Error("bmc grpc: console close failed",
		slog.String("session", session.event.CorrelationID),
		slog.String("error", closeErr.Error()))
	if err == nil {
		return status.Error(codes.Unavailable, teardown.Error())
	}
	// The first failure keeps its code, and the caller learns of both.
	return status.Error(status.Code(err), status.Convert(err).Message()+"; "+teardown.Error())
}

// consoleProfileID reads the first message of a console stream, which names the
// profile. It returns when ctx ends, also while the caller has sent nothing:
// the receive that is left ends with the call.
func consoleProfileID(ctx context.Context, stream grpc.BidiStreamingServer[platformv1.BMCConsoleInput, platformv1.BMCConsoleOutput]) (uint64, error) {
	type message struct {
		input *platformv1.BMCConsoleInput
		err   error
	}
	received := make(chan message, 1)
	go func() {
		input, err := stream.Recv()
		received <- message{input, err}
	}()
	var first message
	select {
	case first = <-received:
	case <-ctx.Done():
		_, err := consoleContextEnd(ctx)
		return 0, err
	}
	if errors.Is(first.err, io.EOF) {
		return 0, status.Error(codes.InvalidArgument, ErrConsoleFirstMessage{}.Error())
	}
	if first.err != nil {
		return 0, first.err
	}
	if _, ok := first.input.GetInput().(*platformv1.BMCConsoleInput_ProfileId); !ok {
		return 0, status.Error(codes.InvalidArgument, ErrConsoleFirstMessage{}.Error())
	}
	if first.input.GetProfileId() == 0 {
		return 0, status.Error(codes.InvalidArgument, ErrInvalidProfileID{}.Error())
	}
	return first.input.GetProfileId(), nil
}

// consoleSession is one open console and what its audit records say.
type consoleSession struct {
	// ctx ends with the caller's stream and when the daemon stops.
	ctx     context.Context
	stream  grpc.BidiStreamingServer[platformv1.BMCConsoleInput, platformv1.BMCConsoleOutput]
	console bmc.Console
	// closeConsole closes console once, and returns that close's error to
	// every call.
	closeConsole func() error
	audit        ConsoleAuditRecorder
	logger       *slog.Logger
	// event is what the open and the close record have in common.
	event iamsdk.AuditEvent
	// recorded is true once the open record is written.
	recorded bool

	bytesOut atomic.Uint64

	// writeMu is held while input goes to the machine, and guards bytesIn.
	writeMu sync.Mutex
	bytesIn uint64

	// ended is closed when the session has a reason to end. mu guards the
	// reason, and is never held while the console is used.
	ended     chan struct{}
	mu        sync.Mutex
	endReason string
	endErr    error
}

// end keeps the first reason the session ended for, and closes the console,
// which unblocks a read of its output and a write of its input.
func (c *consoleSession) end(reason string, err error) {
	c.mu.Lock()
	if c.endReason == "" {
		c.endReason, c.endErr = reason, err
		close(c.ended)
	}
	c.mu.Unlock()
	// AttachConsole reports the error of the close.
	_ = c.closeConsole()
}

// consoleContextEnd says why the end of ctx ended a console call.
func consoleContextEnd(ctx context.Context) (reason string, err error) {
	var stopping ErrConsoleStopping
	if errors.As(context.Cause(ctx), &stopping) {
		return consoleEndedByDaemon, status.Error(codes.Unavailable, stopping.Error())
	}
	return consoleEndedByStream, status.FromContextError(ctx.Err()).Err()
}

// fail ends the session for err, or for the end of ctx when that came first:
// it closes the console too, which fails a read and a write.
func (c *consoleSession) fail(reason string, err error) {
	if c.ctx.Err() != nil {
		reason, err = consoleContextEnd(c.ctx)
	}
	c.end(reason, err)
}

// run carries the session until one side ends it, and returns why it ended.
func (c *consoleSession) run() (reason string, err error) {
	stopWatch := context.AfterFunc(c.ctx, func() { c.end(consoleContextEnd(c.ctx)) })
	defer stopWatch()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		c.carryOutput()
	}()
	<-c.ended
	grace := time.NewTimer(consoleSendGrace)
	defer grace.Stop()
	select {
	case <-sent:
	case <-grace.C:
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.endReason, c.endErr
}

// carryOutput sends the machine's output to the caller until the console or
// the stream ends.
func (c *consoleSession) carryOutput() {
	// The empty output says that the console is open.
	if err := c.stream.Send(&platformv1.BMCConsoleOutput{}); err != nil {
		c.fail(consoleEndedByStream, err)
		return
	}
	go c.carryInput()
	buf := make([]byte, consoleReadBuffer)
	for {
		n, err := c.console.Read(buf)
		if n > 0 {
			if sendErr := c.stream.Send(&platformv1.BMCConsoleOutput{Data: buf[:n]}); sendErr != nil {
				c.fail(consoleEndedByStream, sendErr)
				return
			}
			c.bytesOut.Add(uint64(n))
		}
		if err != nil {
			c.outputEnded(err)
			return
		}
	}
}

// outputEnded ends the session after the console's read returned err. A failed
// write closes the console, which ends the read: the close here ends a write
// that is still in flight, and its reason goes first.
func (c *consoleSession) outputEnded(err error) {
	_ = c.closeConsole()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if errors.Is(err, io.EOF) {
		c.fail(consoleEndedByController, nil)
		return
	}
	c.fail(consoleEndedByFailure, err)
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
			c.fail(consoleEndedByStream, err)
			return
		}
		if in.GetInput() == nil {
			continue
		}
		if _, ok := in.GetInput().(*platformv1.BMCConsoleInput_ProfileId); ok {
			c.end(consoleEndedByFailure, status.Error(codes.InvalidArgument, ErrConsoleFirstMessage{}.Error()))
			return
		}
		if !c.write(in) {
			return
		}
	}
}

// write sends one input message to the machine, and reports whether the
// session goes on. The count changes under the lock of the write, so the close
// record never misses input that was sent.
func (c *consoleSession) write(in *platformv1.BMCConsoleInput) bool {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	select {
	case <-c.ended:
		return false
	default:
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
		c.fail(consoleEndedByFailure, err)
		return false
	}
	return true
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
// bytes it carried each way, never the text. closeErr is the error of a
// console that did not close cleanly.
func (c *consoleSession) recordClose(reason string, closeErr error) error {
	event := c.event
	event.Action = consoleActionClose
	event.Message = "serial console closed"
	if reason == consoleNeverOpened || reason == consoleEndedByFailure || closeErr != nil {
		event.Outcome = iamsdk.AuditOutcomeFailure
	}
	c.writeMu.Lock()
	event.Details = map[string]any{
		"caller_tenant":         c.event.Details["caller_tenant"],
		"reason":                reason,
		"bytes_to_machine":      c.bytesIn,
		"bytes_from_controller": c.bytesOut.Load(),
	}
	c.writeMu.Unlock()
	if closeErr != nil {
		event.Details["close_error"] = closeErr.Error()
	}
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
	if identity := IdentityFromContext(ctx); actor.ID == "" && identity != nil {
		// A certificate that resolved to no IAM user is named by its own ID.
		actor.ID = identity.ID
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
