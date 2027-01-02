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
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/metadata"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// attachOn names the machine on a new console stream and returns the first
// answer's error.
func attachOn(ctx context.Context, conn *grpc.ClientConn) (platformv1.BMCService_AttachConsoleClient, error) {
	stream, err := platformv1.NewBMCServiceClient(conn).AttachConsole(ctx)
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&platformv1.BMCConsoleInput{
		Input: &platformv1.BMCConsoleInput_ProfileId{ProfileId: consoleProfile},
	}); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	_, err = stream.Recv()
	return stream, err
}

// checkConsoleActor checks that audit holds an open and a close of actor.
func checkConsoleActor(t *testing.T, audit *consoleAuditLog, actor string) {
	t.Helper()
	events := audit.records()
	if len(events) != 2 {
		t.Fatalf("%d records, want an open and a close", len(events))
	}
	for _, e := range events {
		if e.Actor == nil || e.Actor.ID != actor {
			t.Errorf("%s: actor %+v, want %q", e.Action, e.Actor, actor)
		}
	}
}

// The mTLS listener opens a console only for a token with bmc:console.
func TestAttachConsole_MTLSListenerNeedsBMCConsole(t *testing.T) {
	// The certificate and the tokens are of the system tenant, so the grant is
	// all that a refused caller misses.
	const certTenant = "gate-test"
	pki := newGatePKI(t)
	config := failClosedConfig()
	config.EnableMTLS = true
	config.TLSCertificate = &pki.server
	config.MTLSClientCAPool = pki.pool
	config.CAService = lifecycleCA(t)
	key := newPTIssuerKey(t)
	shared := newSharedValidator(t, key.jwksHandler(t).URL, true)
	sign := func(k *ptIssuerKey, scope string) string {
		return k.sign(t, "user-1", certTenant, []string{scope})
	}
	cert := []tls.Certificate{pki.client}
	for _, tc := range []struct {
		name        string
		noValidator bool
		certs       []tls.Certificate
		token       string
		want        codes.Code
	}{
		{"certificate only", false, cert, "", codes.PermissionDenied},
		{"token without bmc:console", false, cert, sign(key, "bmc:admin"), codes.PermissionDenied},
		{"token of another issuer", false, cert, sign(newPTIssuerKey(t), "bmc:console"), codes.Unauthenticated},
		{"token without a certificate", false, nil, sign(key, "bmc:console"), codes.Unauthenticated},
		{"no validator for the token", true, cert, sign(key, "bmc:console"), codes.PermissionDenied},
		{"certificate and token", false, cert, sign(key, "bmc:console"), codes.OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			validator := shared
			if tc.noValidator {
				validator = nil
			}
			sel, err := selectGRPCTCPAuth(config, validator, nil, logging.DefaultLogger(), nil)
			if err != nil {
				t.Fatalf("selectGRPCTCPAuth: %v", err)
			}
			opts, err := grpcTCPServerTLS(config, logging.DefaultLogger(), nil)
			if err != nil {
				t.Fatalf("grpcTCPServerTLS: %v", err)
			}
			opener, audit := &fakeConsoleOpener{console: newFakeConsole()}, &consoleAuditLog{}
			server := grpc.NewServer(append(opts, sel.options()...)...)
			svc := consoleService(opener, audit)
			svc.SetSystemTenant(certTenant)
			platformv1.RegisterBMCServiceServer(server, svc)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(server.Stop)
			conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(
				&tls.Config{RootCAs: pki.pool, Certificates: tc.certs, MinVersion: tls.VersionTLS13})))
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			ctx := t.Context()
			if tc.token != "" {
				ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tc.token)
			}
			stream, err := attachOn(ctx, conn)
			if got := statusCode(err); got != tc.want {
				t.Fatalf("AttachConsole = %v, want %v", err, tc.want)
			}
			if tc.want != codes.OK {
				if calls, _ := opener.counts(); calls != 0 || len(audit.records()) != 0 {
					t.Errorf("a refused caller reached the console: %d opens, %d records", calls, len(audit.records()))
				}
				return
			}
			if err := stream.CloseSend(); err != nil {
				t.Fatalf("CloseSend: %v", err)
			}
			server.GracefulStop()
			checkConsoleActor(t, audit, "user-1")
		})
	}
}

// foreignPeer is the Unix listener's transport with one change: the handshake
// reports uid for the peer, whoever it is. It shows what the daemon decides
// after the handshake, not that the handshake reads the peer's account:
// TestConsolePeer_AnotherAccountIsRefused in test/integration/writerclass
// connects from a process of another account.
type foreignPeer struct {
	credentials.TransportCredentials
	uid uint32
}

// foreignPeerInfo is the handshake's result with the other account.
type foreignPeerInfo struct {
	peercred.CredentialsAuthInfo
	creds peercred.UnixCredentials
}

func (i foreignPeerInfo) Credentials() peercred.UnixCredentials { return i.creds }

func (f foreignPeer) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := f.TransportCredentials.ServerHandshake(raw)
	read, ok := info.(peercred.CredentialsAuthInfo)
	if err != nil || !ok {
		return conn, info, err
	}
	creds := read.Credentials()
	creds.UID = f.uid
	return conn, foreignPeerInfo{read, creds}, nil
}

func (f foreignPeer) Clone() credentials.TransportCredentials { return f }

// unixConsole serves svc as the daemon's Unix listener does, with extra
// options, and returns a connection to it and a function that drains it.
func unixConsole(t *testing.T, svc *BMCGRPCService, extra ...grpc.ServerOption) (conn *grpc.ClientConn, drain func()) {
	t.Helper()
	dir, err := os.MkdirTemp("", "s2729")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	server := grpc.NewServer(append(unixGRPCServerOptions(nil), extra...)...)
	platformv1.RegisterBMCServiceServer(server, svc)
	listener, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err = grpc.NewClient("unix://"+listener.Addr().String(), grpc.WithTransportCredentials(local.NewCredentials()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, server.GracefulStop
}

// The Unix listener opens a console for the daemon's own account.
func TestAttachConsole_UnixListenerOwnAccount(t *testing.T) {
	audit := &consoleAuditLog{}
	conn, drain := unixConsole(t, consoleService(&fakeConsoleOpener{console: newFakeConsole()}, audit))
	stream, err := attachOn(t.Context(), conn)
	if err != nil {
		t.Fatalf("AttachConsole: %v", err)
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatalf("CloseSend: %v", err)
	}
	drain()
	checkConsoleActor(t, audit, "uid:"+strconv.Itoa(os.Geteuid()))
}

// A caller whose handshake reported another account is refused before a record
// is written or the controller is contacted.
func TestAttachConsole_RefusesAnotherAccountAfterTheHandshake(t *testing.T) {
	controller, svc := newConsoleBMC(t, bmc.ProtocolIPMI)
	refused := &consoleAuditLog{}
	conn, drain := unixConsole(t, consoleService(svc, refused),
		grpc.Creds(foreignPeer{peercred.NewUnixTransportCredentials(), uint32(os.Geteuid()) + 1000}))
	if _, err := attachOn(t.Context(), conn); statusCode(err) != codes.PermissionDenied {
		t.Errorf("AttachConsole of another account = %v, want PermissionDenied", err)
	}
	drain()
	if records, contacts := refused.records(), controller.contacts(); len(records) != 0 || contacts != 0 {
		t.Errorf("another account reached the console: %d records, %d contacts", len(records), contacts)
	}
}

// A certificate that names no IAM user is recorded by its own identity.
func TestAttachConsole_RecordsTheCertificateIdentity(t *testing.T) {
	audit := &consoleAuditLog{}
	ctx := context.WithValue(grpcapi.ContextWithAuthorizedContext(t.Context(),
		&platformtoken.AuthorizedContext{TenantID: toggleSystemTenant}), ContextKeyIdentity, &auth.Identity{ID: "operator-cert"})
	svc := consoleService(&fakeConsoleOpener{err: errors.New("no console")}, audit)
	if err := svc.AttachConsole(&consoleStreamStub{ctx: ctx}); err == nil {
		t.Fatal("AttachConsole succeeded without a console")
	}
	checkConsoleActor(t, audit, "operator-cert")
}

func TestAttachConsole_ReportsAFailedClose(t *testing.T) {
	for name, writeErr := range map[string]error{"the caller closes": nil, "a write failed first": errors.New("lost")} {
		t.Run(name, func(t *testing.T) {
			console, audit := newFakeConsole(), &consoleAuditLog{}
			console.closeErr, console.writeErr = errors.New("no answer from 192.0.2.10"), writeErr
			client, served := consoleServer(t, consoleService(&fakeConsoleOpener{console: console}, audit))
			stream := openConsole(t, client)
			if writeErr != nil {
				sendConsole(t, stream, "x")
			} else if err := stream.CloseSend(); err != nil {
				t.Fatalf("CloseSend: %v", err)
			}
			_, err := stream.Recv()
			if statusCode(err) == codes.OK || !strings.Contains(err.Error(), ErrConsoleTeardown{}.Error()) {
				t.Errorf("Recv = %v, want the teardown error", err)
			}
			served()
			events := audit.records()
			if len(events) != 2 {
				t.Fatalf("%d records, want 2", len(events))
			}
			if closed := events[1]; closed.Outcome != iamsdk.AuditOutcomeFailure || closed.Details["close_error"] != console.closeErr.Error() {
				t.Errorf("close record = %v %v, want a failure with the close error", closed.Outcome, closed.Details)
			}
		})
	}
}

// blockedStream is a caller that opens a console and does not read its output.
type blockedStream struct {
	consoleStreamStub
	sending chan struct{}
}

func (s *blockedStream) Send(*platformv1.BMCConsoleOutput) error {
	close(s.sending)
	<-s.ctx.Done()
	return s.ctx.Err()
}

// Every way the daemon stops ends an open console and waits for its close
// record, and refuses a new one.
func TestDaemonStop_EndsConsoles(t *testing.T) {
	for name, stop := range map[string]func(*Daemon){
		"Stop":      func(d *Daemon) { _ = d.Stop(context.Background()) },
		"ForceStop": func(d *Daemon) { _ = d.ForceStop() },
		"rollback":  func(d *Daemon) { d.rollbackPartialStart(context.Background()) },
	} {
		t.Run(name, func(t *testing.T) {
			audit := &consoleAuditLog{}
			svc := consoleService(&fakeConsoleOpener{console: newFakeConsole()}, audit)
			d := consoleDaemon(t, svc)

			ctx, cancel := context.WithCancel(grpcapi.ContextWithAuthorizedContext(context.Background(), toggleGrant(toggleSystemTenant)))
			t.Cleanup(cancel)
			stream := &blockedStream{consoleStreamStub{ctx: ctx}, make(chan struct{})}
			result := make(chan error, 1)
			go func() { result <- svc.AttachConsole(stream) }()
			<-stream.sending

			stop(d)

			events := audit.records()
			if len(events) != 2 || events[1].Details["reason"] != consoleEndedByDaemon {
				t.Fatalf("records after the stop = %v, want the open and the daemon's close", events)
			}
			if err := <-result; statusCode(err) != codes.Unavailable {
				t.Errorf("AttachConsole = %v, want Unavailable", err)
			}
			// Only a rollback, which a Start can follow, admits consoles again.
			end, err := svc.consoles.begin(func(error) {})
			if refused := errors.As(err, new(ErrConsoleStopping)); refused == (name == "rollback") {
				t.Errorf("a new console after %s = %v", name, err)
			}
			if err == nil {
				end()
			}
		})
	}
}

// A stop does not wait past its bound or a forced stop.
func TestLiveConsoles_StopIsBounded(t *testing.T) {
	var consoles liveConsoles
	if _, err := consoles.begin(func(error) {}); err != nil {
		t.Fatalf("begin: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	defer cancel()
	if err := consoles.stop(ctx, nil, time.Hour); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("stop = %v, want DeadlineExceeded", err)
	}
	forced := make(chan struct{})
	close(forced)
	if err := consoles.stop(t.Context(), forced, time.Millisecond); !errors.As(err, new(ErrConsoleStopping)) {
		t.Errorf("forced stop = %v, want ErrConsoleStopping", err)
	}
}

// A stop that gives up leaves nothing behind that waits for the sessions: the
// bubble fails the test when one of its goroutines still waits at its end.
func TestLiveConsoles_StopLeavesNoWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var consoles liveConsoles
		for range 2 {
			if _, err := consoles.begin(func(error) {}); err != nil {
				t.Fatalf("begin: %v", err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := consoles.stop(ctx, nil, time.Hour); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("stop = %v, want DeadlineExceeded", err)
		}
		forced := make(chan struct{})
		close(forced)
		start := time.Now()
		if err := consoles.stop(t.Context(), forced, time.Minute); !errors.As(err, new(ErrConsoleStopping)) {
			t.Errorf("forced stop = %v, want ErrConsoleStopping", err)
		}
		if took := time.Since(start); took != time.Minute {
			t.Errorf("a forced stop waited %v, want its grace of one minute", took)
		}
	})
}

// silentStream is a caller that has not named its machine yet.
type silentStream struct {
	consoleStreamStub
	receiving chan struct{}
}

func (s *silentStream) Recv() (*platformv1.BMCConsoleInput, error) {
	close(s.receiving)
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}

// consoleDaemon returns a running daemon that serves svc alone.
func consoleDaemon(t *testing.T, svc *BMCGRPCService) *Daemon {
	t.Helper()
	config := DefaultConfig()
	config.Logger = logging.DefaultLogger()
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	d := &Daemon{logger: config.Logger, config: config, service: service, bmcGRPCService: svc}
	d.running.Store(true)
	return d
}

// A stop ends a call whose first message has not come.
func TestDaemonStop_EndsAConsoleWithoutItsProfile(t *testing.T) {
	audit, opener := &consoleAuditLog{}, &fakeConsoleOpener{console: newFakeConsole()}
	svc := consoleService(opener, audit)
	d := consoleDaemon(t, svc)
	ctx, cancel := context.WithCancel(grpcapi.ContextWithAuthorizedContext(context.Background(), toggleGrant(toggleSystemTenant)))
	t.Cleanup(cancel)
	stream := &silentStream{consoleStreamStub{ctx: ctx}, make(chan struct{})}
	result := make(chan error, 1)
	go func() { result <- svc.AttachConsole(stream) }()
	<-stream.receiving

	_ = d.Stop(context.Background())

	select {
	case err := <-result:
		if statusCode(err) != codes.Unavailable {
			t.Errorf("AttachConsole = %v, want Unavailable", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the call still waits for its first message after the stop")
	}
	if calls, _ := opener.counts(); calls != 0 || len(audit.records()) != 0 {
		t.Errorf("%d opens and %d records without a profile, want none", calls, len(audit.records()))
	}
}

// slowCloseAudit holds the write of the close record until stored is closed.
type slowCloseAudit struct {
	consoleAuditLog
	closing, stored chan struct{}
}

func (a *slowCloseAudit) Record(ctx context.Context, event *iamsdk.AuditEvent) (string, error) {
	if event.Action == consoleActionClose {
		close(a.closing)
		<-a.stored
	}
	return a.consoleAuditLog.Record(ctx, event)
}

// A ForceStop during a Stop leaves the audit service up until the close record
// of an open console is stored.
func TestDaemonForceStop_DuringStopKeepsTheCloseRecord(t *testing.T) {
	audit := &slowCloseAudit{closing: make(chan struct{}), stored: make(chan struct{})}
	svc := consoleService(&fakeConsoleOpener{console: newFakeConsole()}, audit)
	d := consoleDaemon(t, svc)
	ctx, cancel := context.WithCancel(grpcapi.ContextWithAuthorizedContext(context.Background(), toggleGrant(toggleSystemTenant)))
	t.Cleanup(cancel)
	stream := &blockedStream{consoleStreamStub{ctx: ctx}, make(chan struct{})}
	go func() { _ = svc.AttachConsole(stream) }()
	<-stream.sending

	forced := d.forceStop.wait()
	stopped, forceStopped := make(chan struct{}), make(chan struct{})
	go func() { defer close(stopped); _ = d.Stop(context.Background()) }()
	<-audit.closing
	go func() { defer close(forceStopped); _ = d.ForceStop() }()
	<-forced
	select {
	case <-stopped:
		t.Error("Stop tore the services down before the close record was stored")
	case <-time.After(100 * time.Millisecond):
	}
	close(audit.stored)
	<-stopped
	<-forceStopped
	if events := audit.records(); len(events) != 2 || events[1].Action != consoleActionClose {
		t.Errorf("records = %v, want the open and the close", events)
	}
}

// claimingOpener opens a fake console that holds the real claim on one machine
// and gives it back only when its slow close ends.
type claimingOpener struct{ config *bmc.Config }

type claimedConsole struct {
	*fakeConsole
	release func()
}

func (c *claimedConsole) Close() error {
	time.Sleep(50 * time.Millisecond)
	defer c.release()
	return c.fakeConsole.Close()
}

func (o claimingOpener) OpenConsole(_ context.Context, _ uint64, admit func(string) error) (bmc.Console, error) {
	release, err := bmc.ClaimConsole(o.config)
	if err != nil {
		return nil, err
	}
	if err := admit(o.config.Address); err != nil {
		release()
		return nil, err
	}
	return &claimedConsole{newFakeConsole(), release}, nil
}

// When the embedded adapter's Close returns, the machine's console is free.
func TestEmbeddedClose_FreesTheMachine(t *testing.T) {
	svc := consoleService(claimingOpener{&bmc.Config{Address: "198.51.100.77"}}, &consoleAuditLog{})
	for range 3 {
		adapter, err := embedded.New(&embedded.ServiceRegistry{BMC: svc, CallerContext: peercred.ContextWithProcessCredentials})
		if err != nil {
			t.Fatalf("embedded.New: %v", err)
		}
		stream, err := platformv1.NewBMCServiceClient(adapter.Connection()).AttachConsole(t.Context())
		if err != nil {
			t.Fatalf("AttachConsole: %v", err)
		}
		if err := stream.Send(&platformv1.BMCConsoleInput{
			Input: &platformv1.BMCConsoleInput_ProfileId{ProfileId: consoleProfile},
		}); err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("Send: %v", err)
		}
		if _, err := stream.Recv(); err != nil {
			t.Fatalf("the console did not open: %v", err)
		}
		if err := adapter.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
}

// movingStore is a profile whose controller changes while the open is recorded.
type movingStore struct {
	*consoleAuditLog
	profile *entities.DeviceProfile
}

func (m movingStore) Record(ctx context.Context, event *iamsdk.AuditEvent) (string, error) {
	if event.Action == consoleActionOpen {
		m.profile.BMC.Address = "198.51.100.88"
	}
	return m.consoleAuditLog.Record(ctx, event)
}

// A profile that names another controller after the open record is refused
// before the account of that controller is read, which can sign in to it.
func TestAttachConsole_ChangedProfileReadsNoAccount(t *testing.T) {
	profiles := profileSvcWithBMCAccount(consoleProfile)
	profile := profiles.profiles[consoleProfile]
	profile.BMC.Protocol = entities.BMCProtocolIPMI
	store := &settlingStore{}
	b, _ := newConsoleBMC(t, bmc.ProtocolIPMI)
	svc, err := bmc.NewService(bmc.ServiceParams{Factory: b, Profiles: newDeviceProfileStore(profiles, nil, store)})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	audit := &consoleAuditLog{}
	client, _ := consoleServer(t, consoleService(svc, movingStore{audit, profile}))
	if _, err := attach(t, client, "console").Recv(); statusCode(err) != codes.Aborted {
		t.Fatalf("Recv = %v, want Aborted", err)
	}
	if store.reads != 0 || b.contacts() != 0 {
		t.Errorf("%d account reads and %d contacts for the new controller, want none", store.reads, b.contacts())
	}
}

// settlingStore counts the reads of the account, each of which can sign in to
// the controller to settle a rotation.
type settlingStore struct {
	fixedCredStore
	reads int
}

func (s *settlingStore) Get(ctx context.Context, address string) (*bmc.Credentials, error) {
	s.reads++
	return s.fixedCredStore.Get(ctx, address)
}

func TestAttachConsole_RefusedRecordReadsNoAccount(t *testing.T) {
	profiles := profileSvcWithBMCAccount(consoleProfile)
	profiles.profiles[consoleProfile].BMC.Protocol = entities.BMCProtocolIPMI
	store := &settlingStore{}
	b, _ := newConsoleBMC(t, bmc.ProtocolIPMI)
	endpoints := newDeviceProfileStore(profiles, nil, store)
	svc, err := bmc.NewService(bmc.ServiceParams{Factory: b, Profiles: endpoints})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	audit := &consoleAuditLog{refuse: map[string]error{consoleActionOpen: errors.New("store down")}}
	client, _ := consoleServer(t, consoleService(svc, audit))
	if _, err := attach(t, client, "console").Recv(); statusCode(err) != codes.Unavailable {
		t.Fatalf("Recv = %v, want Unavailable", err)
	}
	if store.reads != 0 || b.contacts() != 0 {
		t.Errorf("%d account reads and %d contacts before the open record, want none", store.reads, b.contacts())
	}
	config, err := endpoints.Endpoint(t.Context(), consoleProfile)
	if err != nil {
		t.Fatalf("Endpoint: %v", err)
	}
	assertAccount(t, config, "", "")
}
