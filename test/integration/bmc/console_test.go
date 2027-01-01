// This file tests the serial console over each transport that carries it.

//go:build integration

package bmc_integration

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/rmcpsim"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	bmcsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/bmc"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// consoleOperator is the subject of the one token the hosted gRPC listener
// accepts.
const consoleOperator = "console-operator"

// vbmcProfile is the profile store of a hosted service: every profile is the
// machine of the simulated controller, and account reads its account.
type vbmcProfile struct {
	account func() (username, password string)
}

// vbmcAccount is the account of the simulated controller.
func vbmcAccount() (username, password string) {
	return getEnvOrDefault("VBMC_IPMI_USER", "ADMIN"), getEnvOrDefault("VBMC_IPMI_PASSWORD", "ADMIN")
}

func (p vbmcProfile) Get(ctx context.Context, id uint64) (*bmc.Config, error) {
	return p.Account(ctx, id, func(*bmc.Config) error { return nil })
}

// Endpoint names the controller. It does not read the account.
func (vbmcProfile) Endpoint(context.Context, uint64) (*bmc.Config, error) {
	host, port := IPMIEndpoint(VBMCFlavorDell)
	return &bmc.Config{
		Address:            host,
		Port:               port,
		Protocol:           bmc.ProtocolIPMI,
		SOLPayloadInstance: 1,
	}, nil
}

// Account reads the account once check has accepted the controller.
func (p vbmcProfile) Account(ctx context.Context, id uint64, check func(*bmc.Config) error) (*bmc.Config, error) {
	config, err := p.Endpoint(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := check(config); err != nil {
		return nil, err
	}
	config.Username, config.Password = p.account()
	return config, nil
}

// The account is read only for a controller that was accepted.
func TestVBMCProfile_ReadsTheAccountAfterTheCheck(t *testing.T) {
	reads := 0
	profile := vbmcProfile{account: func() (string, string) {
		reads++
		return vbmcAccount()
	}}
	endpoint, err := profile.Endpoint(t.Context(), DefaultTestProfileID)
	if err != nil {
		t.Fatalf("Endpoint: %v", err)
	}
	if endpoint.Username != "" || endpoint.Password != "" {
		t.Error("the endpoint carries an account")
	}
	refused := errors.New("refused")
	if _, err := profile.Account(t.Context(), DefaultTestProfileID, func(*bmc.Config) error { return refused }); !errors.Is(err, refused) {
		t.Errorf("Account of a refused controller = %v, want %v", err, refused)
	}
	if reads != 0 {
		t.Fatalf("the account was read %d times before the controller was accepted", reads)
	}
	config, err := profile.Get(t.Context(), DefaultTestProfileID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if config.Username == "" || config.Password == "" || reads != 1 {
		t.Errorf("Get returned an account %t after %d reads, want it after one", config.Username != "", reads)
	}
}

// consoleTrail is the audit trail of one hosted service.
type consoleTrail struct {
	mu     sync.Mutex
	events []iamsdk.AuditEvent
}

func (a *consoleTrail) Record(_ context.Context, event *iamsdk.AuditEvent) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, *event)
	return event.CorrelationID, nil
}

// check asserts that the trail holds one open and one close of one session,
// both by actor on the machine of profileID.
func (a *consoleTrail) check(t *testing.T, actor string, profileID uint64) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.events) != 2 {
		t.Fatalf("%d audit records, want an open and a close: %+v", len(a.events), a.events)
	}
	opened, closed := a.events[0], a.events[1]
	if opened.Action != "bmc_console_open" || closed.Action != "bmc_console_close" {
		t.Errorf("actions = %q, %q; want the open, then the close", opened.Action, closed.Action)
	}
	if opened.CorrelationID == "" || opened.CorrelationID != closed.CorrelationID {
		t.Errorf("session IDs = %q, %q; want one", opened.CorrelationID, closed.CorrelationID)
	}
	address, _ := IPMIEndpoint(VBMCFlavorDell)
	for _, e := range a.events {
		if e.Actor == nil || e.Actor.ID != actor {
			t.Errorf("%s: actor = %+v, want %s", e.Action, e.Actor, actor)
		}
		if e.Resource == nil || e.Resource.ID != strconv.FormatUint(profileID, 10) || e.Resource.Name != address {
			t.Errorf("%s: resource = %+v, want profile %d at %s", e.Action, e.Resource, profileID, address)
		}
	}
}

// operatorToken accepts one token, which carries bmc:console only.
type operatorToken string

func (o operatorToken) ValidateToken(_ context.Context, token string) (bool, error) {
	return token == string(o), nil
}

func (o operatorToken) AuthorizeToken(_ context.Context, token, permission, _, _, _ string) (*platformtoken.AuthorizedContext, error) {
	if token != string(o) {
		return nil, grpcapi.ErrTokenValidationFailed{}
	}
	if permission != "bmc:console" {
		return nil, &platformtoken.ScopeDeniedError{}
	}
	return &platformtoken.AuthorizedContext{
		Subject: consoleOperator, TenantID: helpers.HarnessTenantID, Scopes: []string{permission},
	}, nil
}

// bearer sends its token with every call.
type bearer string

func (b bearer) stream(ctx context.Context, desc *grpc.StreamDesc, conn *grpc.ClientConn, method string,
	next grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	return next(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+string(b)), desc, conn, method, opts...)
}

// hostBMC returns the daemon's BMC service for the simulated controller, and
// its audit trail.
func hostBMC(t *testing.T) (*daemon.BMCGRPCService, *consoleTrail) {
	t.Helper()
	service, err := bmc.NewService(bmc.ServiceParams{
		Factory:  bmc.NewIPMIClientFactory(slog.Default()),
		Profiles: vbmcProfile{account: vbmcAccount},
	})
	if err != nil {
		t.Fatalf("bmc.NewService: %v", err)
	}
	trail := &consoleTrail{}
	host := daemon.NewBMCGRPCService(service, nil, slog.Default())
	host.SetSystemTenant(helpers.HarnessTenantID)
	host.SetConsole(service, trail)
	return host, trail
}

// serveBMC serves host on listener and returns a client that dials target.
func serveBMC(t *testing.T, host *daemon.BMCGRPCService, listener net.Listener, serverOpts []grpc.ServerOption,
	target string, dialOpts ...grpc.DialOption) *bmcsvc.Client {
	t.Helper()
	server := grpc.NewServer(serverOpts...)
	platformv1.RegisterBMCServiceServer(server, host)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(target, dialOpts...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return bmcsvc.NewClientFromGRPC(platformv1.NewBMCServiceClient(conn))
}

// newHostedGRPC serves host over TLS to the holder of a bmc:console token.
func newHostedGRPC(t *testing.T, host *daemon.BMCGRPCService) *bmcsvc.Client {
	t.Helper()
	// The HTTPS test server supplies a certificate and a client that trusts it.
	pki := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(pki.Close)
	serverTLS := pki.TLS.Clone()
	serverTLS.NextProtos = nil
	clientTLS := pki.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	clientTLS.NextProtos = nil
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	const token = "console-token"
	return serveBMC(t, host, listener, []grpc.ServerOption{
		grpc.Creds(credentials.NewTLS(serverTLS)),
		grpc.StreamInterceptor(grpcapi.OIDCStreamInterceptor(grpcapi.WithTokenValidator(operatorToken(token)))),
	}, listener.Addr().String(),
		grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)),
		grpc.WithStreamInterceptor(bearer(token).stream))
}

// newHostedUnix serves host on a Unix socket that reads its peer's account.
func newHostedUnix(t *testing.T, host *daemon.BMCGRPCService) *bmcsvc.Client {
	t.Helper()
	// The name of a test's own directory can be too long for a socket path.
	dir, err := os.MkdirTemp("", "sol")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	listener, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	return serveBMC(t, host, listener, []grpc.ServerOption{
		grpc.Creds(peercred.NewUnixTransportCredentials()),
		grpc.StreamInterceptor(peercred.UnixCredentialsStreamInterceptor()),
	}, "unix://"+listener.Addr().String(), grpc.WithTransportCredentials(local.NewCredentials()))
}

// newHostedEmbedded returns a client that calls host in this process.
func newHostedEmbedded(t *testing.T, host *daemon.BMCGRPCService) *bmcsvc.Client {
	t.Helper()
	adapter, err := embedded.New(&embedded.ServiceRegistry{
		BMC:           host,
		CallerContext: peercred.ContextWithProcessCredentials,
	})
	if err != nil {
		t.Fatalf("embedded.New: %v", err)
	}
	client, err := bmcsvc.NewClient(adapter)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

// expectConsole reads console output until it holds all of want.
func expectConsole(t *testing.T, console io.Reader, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(console, got); err != nil {
		t.Fatalf("read the console: %v (got %q)", err, bytes.TrimRight(got, "\x00"))
	}
	if string(got) != want {
		t.Fatalf("console output = %q, want %q", got, want)
	}
}

// useConsole types and reads on the console of the simulated controller, checks
// that the machine has one console session, and closes it.
func useConsole(t *testing.T, ctx context.Context, client *bmcsvc.Client) {
	t.Helper()
	console, err := client.AttachConsole(ctx, DefaultTestProfileID)
	if err != nil {
		t.Fatalf("AttachConsole: %v", err)
	}
	t.Cleanup(func() { _ = console.Close() })
	if _, err := io.WriteString(console, "uname -a\r"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	expectConsole(t, console, "uname -a\r")
	if err := console.SendBreak(); err != nil {
		t.Fatalf("SendBreak: %v", err)
	}
	expectConsole(t, console, rmcpsim.ConsoleBreakEcho)

	second, err := client.AttachConsole(ctx, DefaultTestProfileID)
	if err == nil {
		_ = second.Close()
		t.Fatal("a second console session opened")
	}
	if got := status.Code(err); got != codes.FailedPrecondition {
		t.Errorf("a second session = %v (%v), want FailedPrecondition", got, err)
	}
	if err := console.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestBMCConsole_GRPCUnixEmbedded uses the console over each transport that
// carries it. Each transport has its own audit trail, which must name the
// caller and the machine at the open and at the close. The next transport
// opens the same console, so each close has freed it.
func TestBMCConsole_GRPCUnixEmbedded(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	t.Cleanup(cancel)
	account := "uid:" + strconv.Itoa(os.Geteuid())
	for _, tc := range []struct {
		name   string
		client func(*testing.T, *daemon.BMCGRPCService) *bmcsvc.Client
		actor  string
	}{
		{"gRPC", newHostedGRPC, consoleOperator},
		{"Unix", newHostedUnix, account},
		{"Embedded", newHostedEmbedded, account},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, trail := hostBMC(t)
			useConsole(t, ctx, tc.client(t, host))
			trail.check(t, tc.actor, DefaultTestProfileID)
		})
	}
}

// TestBMCConsole_Daemon uses the console of the running platformd. Its gRPC
// listener refuses a caller that has a client certificate and no token.
func TestBMCConsole_Daemon(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	t.Cleanup(cancel)
	grpcAdapter, unixAdapter := NewGRPCAdapter(), NewUnixAdapter()
	setUpAdapter(t, ctx, grpcAdapter)
	setUpAdapter(t, ctx, unixAdapter)

	console, err := grpcAdapter.client.AttachConsole(ctx, DefaultTestProfileID)
	if err == nil {
		_ = console.Close()
		t.Fatal("a client certificate alone opened the console")
	}
	if got := status.Code(err); got != codes.PermissionDenied {
		t.Errorf("AttachConsole with a certificate only = %v (%v), want PermissionDenied", got, err)
	}
	useConsole(t, ctx, unixAdapter.client)
}
