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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/metadata"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const (
	consoleProfile = 7
	consoleAddress = "192.0.2.10"
)

// fakeConsole is a console whose machine echoes its input.
type fakeConsole struct {
	out      *io.PipeReader
	machine  *io.PipeWriter
	writeErr error
	closeErr error

	mu     sync.Mutex
	breaks int
	closed bool
}

func newFakeConsole() *fakeConsole {
	r, w := io.Pipe()
	return &fakeConsole{out: r, machine: w}
}

func (c *fakeConsole) Read(p []byte) (int, error) { return c.out.Read(p) }

func (c *fakeConsole) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.machine.Write(p)
}

func (c *fakeConsole) SendBreak() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.breaks++
	return nil
}

func (c *fakeConsole) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return errors.Join(c.closeErr, c.out.CloseWithError(io.ErrClosedPipe))
}

func (c *fakeConsole) state() (breaks int, closed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.breaks, c.closed
}

// fakeConsoleOpener hands out console once admit has accepted the open.
type fakeConsoleOpener struct {
	console *fakeConsole
	err     error

	mu       sync.Mutex
	calls    int
	admitted int
}

func (o *fakeConsoleOpener) OpenConsole(_ context.Context, _ uint64, admit func(string) error) (bmc.Console, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls++
	if err := admit(consoleAddress); err != nil {
		return nil, err
	}
	o.admitted++
	if o.err != nil {
		return nil, o.err
	}
	return o.console, nil
}

func (o *fakeConsoleOpener) counts() (calls, admitted int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.calls, o.admitted
}

// consoleAuditLog stores the records it is given and refuses the actions in
// refuse.
type consoleAuditLog struct {
	refuse map[string]error

	mu     sync.Mutex
	events []*iamsdk.AuditEvent
}

func (l *consoleAuditLog) Record(ctx context.Context, event *iamsdk.AuditEvent) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.refuse[event.Action]; err != nil {
		return "", err
	}
	l.events = append(l.events, event)
	return "id", nil
}

func (l *consoleAuditLog) records() []*iamsdk.AuditEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]*iamsdk.AuditEvent(nil), l.events...)
}

// consoleTokens maps each token of these tests to what it grants.
func consoleTokens() tokenContexts {
	grant := func(tenant string, scopes ...string) *platformtoken.AuthorizedContext {
		return &platformtoken.AuthorizedContext{Subject: "operator-1", TenantID: tenant, Scopes: scopes}
	}
	return tokenContexts{
		"console":      grant(toggleSystemTenant, "bmc:console"),
		"other-tenant": grant("tenant-b", "bmc:console"),
		"every-other": grant(toggleSystemTenant, "bmc:read", "bmc:power", "bmc:write", "bmc:media", "bmc:admin",
			"vm:console", "container:console"),
	}
}

// consoleServer serves svc with the token checks of the gRPC server and
// returns a client of it, and a function that waits until every call served
// so far has returned.
func consoleServer(t *testing.T, svc *BMCGRPCService) (client platformv1.BMCServiceClient, served func()) {
	t.Helper()
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "d.sock"))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	server := grpc.NewServer(grpc.Creds(local.NewCredentials()),
		grpc.StreamInterceptor(grpcapi.OIDCStreamInterceptor(grpcapi.WithTokenValidator(consoleTokens()))))
	platformv1.RegisterBMCServiceServer(server, svc)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("unix://"+listener.Addr().String(), grpc.WithTransportCredentials(local.NewCredentials()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return platformv1.NewBMCServiceClient(conn), server.GracefulStop
}

func consoleService(opener BMCConsoleOpener, audit ConsoleAuditRecorder) *BMCGRPCService {
	svc := newTestService(&fakeBMCService{}, nil)
	svc.SetSystemTenant(toggleSystemTenant)
	svc.SetConsole(opener, audit)
	return svc
}

// attach opens a console stream as the holder of token and names the machine.
func attach(t *testing.T, client platformv1.BMCServiceClient, token string) platformv1.BMCService_AttachConsoleClient {
	t.Helper()
	stream, err := client.AttachConsole(withBearer(t.Context(), token))
	if err != nil {
		t.Fatalf("AttachConsole: %v", err)
	}
	// A refused stream reports its error on Recv; Send may see only io.EOF.
	if err := stream.Send(&platformv1.BMCConsoleInput{
		Input: &platformv1.BMCConsoleInput_ProfileId{ProfileId: consoleProfile},
	}); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("Send: %v", err)
	}
	return stream
}

// openConsole attaches and waits for the empty output of an open console.
func openConsole(t *testing.T, client platformv1.BMCServiceClient) platformv1.BMCService_AttachConsoleClient {
	t.Helper()
	stream := attach(t, client, "console")
	first, err := stream.Recv()
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if len(first.GetData()) != 0 {
		t.Fatalf("first output = %q, want it empty", first.GetData())
	}
	return stream
}

func sendConsole(t *testing.T, stream platformv1.BMCService_AttachConsoleClient, data string) {
	t.Helper()
	if err := stream.Send(&platformv1.BMCConsoleInput{Input: &platformv1.BMCConsoleInput_Data{Data: []byte(data)}}); err != nil {
		t.Fatalf("Send: %v", err)
	}
}

func readConsole(t *testing.T, stream platformv1.BMCService_AttachConsoleClient, n int) string {
	t.Helper()
	var got bytes.Buffer
	for got.Len() < n {
		out, err := stream.Recv()
		if err != nil {
			t.Fatalf("Recv after %q: %v", got.String(), err)
		}
		got.Write(out.GetData())
	}
	return got.String()
}

func TestAttachConsole_NeedsItsOwnPermission(t *testing.T) {
	t.Run("every other permission is refused", func(t *testing.T) {
		opener, audit := &fakeConsoleOpener{console: newFakeConsole()}, &consoleAuditLog{}
		client, _ := consoleServer(t, consoleService(opener, audit))
		_, err := attach(t, client, "every-other").Recv()
		if got := statusCode(err); got != codes.PermissionDenied {
			t.Fatalf("Recv = %v, want PermissionDenied", err)
		}
		if calls, _ := opener.counts(); calls != 0 || len(audit.records()) != 0 {
			t.Errorf("a refused caller reached the console: %d opens, %d records", calls, len(audit.records()))
		}
	})
	t.Run("bmc:console alone opens it", func(t *testing.T) {
		client, _ := consoleServer(t, consoleService(&fakeConsoleOpener{console: newFakeConsole()}, &consoleAuditLog{}))
		stream := openConsole(t, client)
		sendConsole(t, stream, "ls\r")
		if got := readConsole(t, stream, 3); got != "ls\r" {
			t.Errorf("output = %q, want the echo", got)
		}
	})
}

func TestAttachConsole_OtherTenantRefused(t *testing.T) {
	opener, audit := &fakeConsoleOpener{console: newFakeConsole()}, &consoleAuditLog{}
	svc := consoleService(opener, audit)
	client, _ := consoleServer(t, svc)
	_, err := attach(t, client, "other-tenant").Recv()
	if got := statusCode(err); got != codes.PermissionDenied {
		t.Fatalf("Recv = %v, want PermissionDenied", err)
	}
	if calls, _ := opener.counts(); calls != 0 || len(audit.records()) != 0 {
		t.Errorf("a caller of another tenant reached the console: %d opens, %d records", calls, len(audit.records()))
	}

	// Every caller gets the decision the account calls of the service give,
	// but one with neither a token nor a local account holds no bmc:console.
	for _, tc := range bmcTenantCases() {
		if strings.HasPrefix(tc.name, "no credential on ctx") || strings.Contains(tc.name, "operator certificate") {
			tc.admit = false
		}
		t.Run(tc.name, func(t *testing.T) {
			stream := &consoleStreamStub{ctx: tc.ctx}
			err := consoleService(&fakeConsoleOpener{err: errors.New("stop here")}, &consoleAuditLog{}).AttachConsole(stream)
			if refused := statusCode(err) == codes.PermissionDenied; refused == tc.admit {
				t.Errorf("AttachConsole = %v, want admitted = %v", err, tc.admit)
			}
			if stream.received != tc.admit {
				t.Errorf("the stream was read = %v, want %v", stream.received, tc.admit)
			}
		})
	}
}

// consoleStreamStub is a console stream that names the machine and ends.
type consoleStreamStub struct {
	platformv1.BMCService_AttachConsoleServer
	ctx      context.Context
	received bool
}

func (s *consoleStreamStub) Context() context.Context { return s.ctx }

func (s *consoleStreamStub) Recv() (*platformv1.BMCConsoleInput, error) {
	if s.received {
		return nil, io.EOF
	}
	s.received = true
	return &platformv1.BMCConsoleInput{Input: &platformv1.BMCConsoleInput_ProfileId{ProfileId: consoleProfile}}, nil
}

// checkConsoleRecords checks that audit holds one open and one close record
// of one session, that both name the caller and the machine, and that the
// close has the reason and the byte counts.
func checkConsoleRecords(t *testing.T, audit *consoleAuditLog, reason string, toMachine, fromController uint64) {
	t.Helper()
	events := audit.records()
	if len(events) != 2 {
		t.Fatalf("%d records, want an open and a close", len(events))
	}
	opened, closed := events[0], events[1]
	if opened.Action != "bmc_console_open" || closed.Action != "bmc_console_close" {
		t.Fatalf("actions = %q, %q", opened.Action, closed.Action)
	}
	if opened.CorrelationID == "" || opened.CorrelationID != closed.CorrelationID {
		t.Errorf("session IDs = %q, %q; want one", opened.CorrelationID, closed.CorrelationID)
	}
	for _, e := range events {
		if e.Actor == nil || e.Actor.ID != "operator-1" || e.Details["caller_tenant"] != toggleSystemTenant {
			t.Errorf("%s: actor %+v in %v, want operator-1 of the system tenant", e.Action, e.Actor, e.Details["caller_tenant"])
		}
		if e.Resource == nil || e.Resource.ID != "7" || e.Resource.Name != consoleAddress {
			t.Errorf("%s: resource %+v, want profile 7 at %s", e.Action, e.Resource, consoleAddress)
		}
		if e.Timestamp.IsZero() {
			t.Errorf("%s has no time", e.Action)
		}
	}
	if got := closed.Details["reason"]; got != reason {
		t.Errorf("reason = %q, want %q", got, reason)
	}
	if closed.Details["bytes_to_machine"] != toMachine || closed.Details["bytes_from_controller"] != fromController {
		t.Errorf("bytes = %v to the machine, %v from the controller; want %d, %d",
			closed.Details["bytes_to_machine"], closed.Details["bytes_from_controller"], toMachine, fromController)
	}
}

func TestAttachConsole_AuditsOpenAndClose(t *testing.T) {
	const typed = "hunter2\r"
	t.Run("the caller closes", func(t *testing.T) {
		console, audit := newFakeConsole(), &consoleAuditLog{}
		client, served := consoleServer(t, consoleService(&fakeConsoleOpener{console: console}, audit))
		stream := openConsole(t, client)
		if got := audit.records(); len(got) != 1 {
			t.Fatalf("%d records while the console is open, want the open record", len(got))
		}
		sendConsole(t, stream, typed)
		if got := readConsole(t, stream, len(typed)); got != typed {
			t.Fatalf("output = %q, want the echo", got)
		}
		if err := stream.Send(&platformv1.BMCConsoleInput{Input: &platformv1.BMCConsoleInput_SerialBreak{SerialBreak: true}}); err != nil {
			t.Fatalf("Send: %v", err)
		}
		if err := stream.CloseSend(); err != nil {
			t.Fatalf("CloseSend: %v", err)
		}
		if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
			t.Fatalf("Recv after the close = %v, want io.EOF", err)
		}
		served()
		if breaks, closed := console.state(); breaks != 1 || !closed {
			t.Errorf("breaks = %d, console closed = %v; want 1, true", breaks, closed)
		}
		checkConsoleRecords(t, audit, consoleEndedByCaller, uint64(len(typed)), uint64(len(typed)))
		text, err := json.Marshal(audit.records())
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		if bytes.Contains(text, []byte("hunter2")) {
			t.Errorf("the records hold the text of the session: %s", text)
		}
	})
	t.Run("the caller's stream breaks", func(t *testing.T) {
		console, audit := newFakeConsole(), &consoleAuditLog{}
		client, served := consoleServer(t, consoleService(&fakeConsoleOpener{console: console}, audit))
		ctx, cancel := context.WithCancel(withBearer(t.Context(), "console"))
		stream, err := client.AttachConsole(ctx)
		if err != nil {
			t.Fatalf("AttachConsole: %v", err)
		}
		if err := stream.Send(&platformv1.BMCConsoleInput{Input: &platformv1.BMCConsoleInput_ProfileId{ProfileId: consoleProfile}}); err != nil {
			t.Fatalf("Send: %v", err)
		}
		if _, err := stream.Recv(); err != nil {
			t.Fatalf("Recv: %v", err)
		}
		cancel()
		served()
		if _, closed := console.state(); !closed {
			t.Error("the console stayed open")
		}
		checkConsoleRecords(t, audit, consoleEndedByStream, 0, 0)
	})
	t.Run("the controller closes", func(t *testing.T) {
		console, audit := newFakeConsole(), &consoleAuditLog{}
		client, served := consoleServer(t, consoleService(&fakeConsoleOpener{console: console}, audit))
		stream := openConsole(t, client)
		if err := console.machine.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
			t.Fatalf("Recv = %v, want io.EOF", err)
		}
		served()
		checkConsoleRecords(t, audit, consoleEndedByController, 0, 0)
	})
	t.Run("a write to the machine fails", func(t *testing.T) {
		console, audit := newFakeConsole(), &consoleAuditLog{}
		console.writeErr = errors.New("connection lost")
		client, served := consoleServer(t, consoleService(&fakeConsoleOpener{console: console}, audit))
		stream := openConsole(t, client)
		sendConsole(t, stream, typed)
		if _, err := stream.Recv(); err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("Recv = %v, want an error", err)
		}
		served()
		checkConsoleRecords(t, audit, consoleEndedByFailure, 0, 0)
	})
	t.Run("the controller refuses the open", func(t *testing.T) {
		audit := &consoleAuditLog{}
		client, served := consoleServer(t, consoleService(&fakeConsoleOpener{err: bmc.ErrConsoleInUse{}}, audit))
		if _, err := attach(t, client, "console").Recv(); statusCode(err) != codes.FailedPrecondition {
			t.Fatalf("Recv = %v, want FailedPrecondition", err)
		}
		served()
		checkConsoleRecords(t, audit, consoleNeverOpened, 0, 0)
	})
}

// consoleBMC is a real BMC service with one profile, and counts the clients
// it builds: with none, no byte has reached the controller.
type consoleBMC struct {
	config  *bmc.Config
	mu      sync.Mutex
	clients int
}

func (b *consoleBMC) Get(context.Context, uint64) (*bmc.Config, error) { return b.config, nil }

func (b *consoleBMC) Endpoint(context.Context, uint64) (*bmc.Config, error) { return b.config, nil }

func (b *consoleBMC) Account(_ context.Context, _ uint64, check func(*bmc.Config) error) (*bmc.Config, error) {
	return b.config, check(b.config)
}

func (b *consoleBMC) NewClient(*bmc.Config) (bmc.Client, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.clients++
	return nil, errors.New("contacted")
}

func (b *consoleBMC) contacts() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.clients
}

func newConsoleBMC(t *testing.T, protocol bmc.Protocol) (*consoleBMC, *bmc.Service) {
	t.Helper()
	b := &consoleBMC{config: &bmc.Config{Address: consoleAddress, Protocol: protocol, Username: "u", Password: "p"}}
	svc, err := bmc.NewService(bmc.ServiceParams{Factory: b, Profiles: b, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return b, svc
}

func TestAttachConsole_NoAuditRecordNoSession(t *testing.T) {
	refused := &consoleAuditLog{refuse: map[string]error{consoleActionOpen: errors.New("store down at 198.51.100.9")}}
	for _, tc := range []struct {
		name  string
		audit ConsoleAuditRecorder
	}{
		{"the record cannot be written", refused},
		{"the daemon has no audit service", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			controller, svc := newConsoleBMC(t, bmc.ProtocolIPMI)
			client, _ := consoleServer(t, consoleService(svc, tc.audit))
			_, err := attach(t, client, "console").Recv()
			if statusCode(err) != codes.Unavailable {
				t.Fatalf("Recv = %v, want Unavailable", err)
			}
			if bytes.Contains([]byte(err.Error()), []byte("198.51.100.9")) {
				t.Errorf("the error names the audit store: %v", err)
			}
			if got := controller.contacts(); got != 0 {
				t.Errorf("the controller was contacted %d times, want 0", got)
			}
			release, err := bmc.ClaimConsole(controller.config)
			if err != nil {
				t.Fatalf("the refused open kept the console: %v", err)
			}
			release()
		})
	}
	t.Run("the close record cannot be written", func(t *testing.T) {
		audit := &consoleAuditLog{refuse: map[string]error{consoleActionClose: errors.New("store down")}}
		client, _ := consoleServer(t, consoleService(&fakeConsoleOpener{console: newFakeConsole()}, audit))
		stream := openConsole(t, client)
		if err := stream.CloseSend(); err != nil {
			t.Fatalf("CloseSend: %v", err)
		}
		if _, err := stream.Recv(); statusCode(err) != codes.Unavailable {
			t.Errorf("Recv = %v, want Unavailable", err)
		}
	})
}

func TestAttachConsole_RedfishHasNoConsole(t *testing.T) {
	controller, svc := newConsoleBMC(t, bmc.ProtocolRedfish)
	audit := &consoleAuditLog{}
	client, _ := consoleServer(t, consoleService(svc, audit))
	_, err := attach(t, client, "console").Recv()
	if statusCode(err) != codes.Unimplemented {
		t.Fatalf("Recv = %v, want Unimplemented", err)
	}
	if want := (bmc.ErrNoConsole{Protocol: bmc.ProtocolRedfish}).Error(); !bytes.Contains([]byte(err.Error()), []byte(want)) {
		t.Errorf("Recv = %v, want it to say %q", err, want)
	}
	if controller.contacts() != 0 || len(audit.records()) != 0 {
		t.Errorf("%d contacts and %d records, want none", controller.contacts(), len(audit.records()))
	}
}

// The first message names the machine and only the first does.
func TestAttachConsole_FirstMessageNamesTheMachine(t *testing.T) {
	data := &platformv1.BMCConsoleInput{Input: &platformv1.BMCConsoleInput_Data{Data: []byte("x")}}
	for name, in := range map[string]*platformv1.BMCConsoleInput{
		"input first": data,
		"empty":       {},
		"profile 0":   {Input: &platformv1.BMCConsoleInput_ProfileId{}},
	} {
		t.Run(name, func(t *testing.T) {
			opener := &fakeConsoleOpener{console: newFakeConsole()}
			client, _ := consoleServer(t, consoleService(opener, &consoleAuditLog{}))
			stream, err := client.AttachConsole(metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer console"))
			if err != nil {
				t.Fatalf("AttachConsole: %v", err)
			}
			if err := stream.Send(in); err != nil {
				t.Fatalf("Send: %v", err)
			}
			if _, err := stream.Recv(); statusCode(err) != codes.InvalidArgument {
				t.Errorf("Recv = %v, want InvalidArgument", err)
			}
			if calls, _ := opener.counts(); calls != 0 {
				t.Errorf("%d opens, want 0", calls)
			}
		})
	}
	t.Run("a second machine", func(t *testing.T) {
		client, _ := consoleServer(t, consoleService(&fakeConsoleOpener{console: newFakeConsole()}, &consoleAuditLog{}))
		stream := openConsole(t, client)
		if err := stream.Send(&platformv1.BMCConsoleInput{Input: &platformv1.BMCConsoleInput_ProfileId{ProfileId: 8}}); err != nil {
			t.Fatalf("Send: %v", err)
		}
		if _, err := stream.Recv(); statusCode(err) != codes.InvalidArgument {
			t.Errorf("Recv = %v, want InvalidArgument", err)
		}
	})
}
