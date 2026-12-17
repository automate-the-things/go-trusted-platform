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

package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const ownedReason = "owned by the process"

// newOwnedService is a process-owned subsystem whose running state the test
// controls.
func newOwnedService(name string, running bool) *subsystemService {
	return &subsystemService{name: name, reason: ownedReason, running: func() bool { return running }}
}

func TestSubsystemService_RefusesStartAndStop(t *testing.T) {
	svc := newOwnedService("tpm", true)
	want := ErrServiceNotControllable{ServiceName: "tpm", Reason: ownedReason}

	for verb, call := range map[string]func(context.Context) error{"start": svc.Start, "stop": svc.Stop} {
		err := call(context.Background())
		var refusal ErrServiceNotControllable
		require.True(t, errors.As(err, &refusal), "%s: got %v", verb, err)
		assert.Equal(t, want, refusal, verb)
	}
	assert.True(t, svc.IsRunning(), "a refused stop must not change the subsystem's state")
	assert.Equal(t, "tpm", svc.Name())
}

func TestSubsystemService_IsRunningFollowsTheProbe(t *testing.T) {
	assert.True(t, newOwnedService("dns", true).IsRunning())
	assert.False(t, newOwnedService("dns", false).IsRunning())
}

func TestErrServiceNotControllable_IsFailedPrecondition(t *testing.T) {
	err := ErrServiceNotControllable{ServiceName: "sdn", Reason: ownedReason}

	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "sdn")
	assert.Contains(t, err.Error(), ownedReason)
}

func TestProcessOwned(t *testing.T) {
	refusal, owned := processOwned(newOwnedService("compute", false))
	assert.True(t, owned)
	assert.Equal(t, ErrServiceNotControllable{ServiceName: "compute", Reason: ownedReason}, refusal)

	_, owned = processOwned(newMockService("compute"))
	assert.False(t, owned, "a registry-controlled service is not process-owned")
}

func TestSubsystemSpecs_CoverEveryNamedServiceType(t *testing.T) {
	for _, name := range []string{"tpm", "sdn", "compute", "dns", "acme", "webservice", "attestation"} {
		spec, ok := subsystemSpecs[serviceTypeFromName(name)]
		require.True(t, ok, "%s has no subsystem spec", name)
		assert.NotEmpty(t, spec.reason, name)
	}
	_, ok := subsystemSpecs[platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED]
	assert.False(t, ok, "an unnamed service type must not be registered")
}

func TestSubsystemProbe_WiredStateIsReadOnce(t *testing.T) {
	d := &Daemon{}
	for _, wired := range []bool{true, false} {
		calls := 0
		probe := d.subsystemProbe(platformv1.ServiceType_SERVICE_TYPE_TPM, subsystemSpec{
			wired: func(*Daemon) bool { calls++; return wired },
		})
		// Status RPCs call the probe while Stop may hold d.mu, so the wiring
		// is read once at registration and never again.
		for i := 0; i < 3; i++ {
			assert.Equal(t, wired, probe())
		}
		assert.Equal(t, 1, calls)
	}
}

func TestSubsystemProbe_ExternalStateComesFromSetSubsystemProbe(t *testing.T) {
	d := &Daemon{}
	probe := d.subsystemProbe(platformv1.ServiceType_SERVICE_TYPE_WEBSERVICE, subsystemSpec{})

	assert.False(t, probe(), "no probe set: not running")

	serving := true
	d.SetSubsystemProbe(platformv1.ServiceType_SERVICE_TYPE_WEBSERVICE, func() bool { return serving })
	assert.True(t, probe())
	serving = false
	assert.False(t, probe(), "the probe is read on every call")

	d.SetSubsystemProbe(platformv1.ServiceType_SERVICE_TYPE_WEBSERVICE, nil)
	assert.False(t, probe(), "a nil probe clears the state")
}

func TestRegisterConfiguredServices_RegistersOnlyEnabledSubsystems(t *testing.T) {
	config := testConfig("/tmp/test-svclife-register.sock")
	config.Services = map[string]ServiceConfig{
		"tpm":        {Enabled: true, Timeout: time.Second},
		"webservice": {Enabled: true, Timeout: time.Second},
		"dns":        {Enabled: false, Timeout: time.Second},
		"kms":        {Enabled: true, Timeout: time.Second},
	}
	d, err := New(config)
	require.NoError(t, err)

	d.registerConfiguredServices()

	d.service.mu.RLock()
	defer d.service.mu.RUnlock()
	require.Contains(t, d.service.services, "tpm")
	require.Contains(t, d.service.services, "webservice")
	assert.NotContains(t, d.service.services, "dns", "a disabled service is not registered")
	assert.NotContains(t, d.service.services, "kms", "a service with no subsystem spec is not registered")
	for _, name := range []string{"tpm", "webservice"} {
		_, owned := processOwned(d.service.services[name].service)
		assert.True(t, owned, name)
	}
}

func TestAutoStart_SkipsProcessOwnedServices(t *testing.T) {
	config := testConfig("/tmp/test-svclife-autostart.sock")
	config.Services = map[string]ServiceConfig{
		"tpm": {Enabled: true, AutoStart: true, Timeout: 5 * time.Second},
	}
	autoStarted := make(chan struct{}, 1)
	d, err := New(config, withAutoStartObserver(func() { autoStarted <- struct{}{} }))
	require.NoError(t, err)

	ctx := context.Background()
	require.NoError(t, d.Start(ctx))
	<-autoStarted

	state := d.service.services["tpm"]
	require.NotNil(t, state)
	state.mu.RLock()
	lastError := state.lastError
	state.mu.RUnlock()
	assert.Empty(t, lastError, "auto-start must not record the refusal as a failure")
	assert.NotEqual(t, platformv1.ServiceStatus_SERVICE_STATUS_ERROR, state.observedStatus())

	require.NoError(t, d.Stop(ctx))
}

func TestShutdown_LeavesProcessOwnedServicesAlone(t *testing.T) {
	svc, err := NewService(DefaultConfig())
	require.NoError(t, err)
	require.NoError(t, svc.RegisterService(newOwnedService("tpm", true)))
	controlled := newMockService("dns")
	require.NoError(t, svc.RegisterService(controlled))
	startForTest(t, svc, "dns")

	resp, err := svc.Shutdown(context.Background(), &platformv1.ShutdownRequest{Graceful: true})
	require.NoError(t, err)

	assert.True(t, resp.GetStatus().GetSuccess(), "shutdown reported %v", resp.GetStatus().GetError())
	assert.Equal(t, int32(1), controlled.stopCount.Load(), "a registry-controlled service is still stopped")
}

// TestListServices_ReportsRealState pins row daemon (#3329): with no verb to
// drive them, listing and status report each subsystem as its probe sees it,
// and follow the probe as it changes.
func TestListServices_ReportsRealState(t *testing.T) {
	svc, err := NewService(DefaultConfig())
	require.NoError(t, err)
	var tpmUp atomic.Bool
	tpmUp.Store(true)
	require.NoError(t, svc.RegisterService(&subsystemService{name: "tpm", reason: ownedReason, running: tpmUp.Load}))
	require.NoError(t, svc.RegisterService(newOwnedService("dns", false)))

	listed := func() map[string]platformv1.ServiceStatus {
		t.Helper()
		resp, err := svc.ListServices(context.Background(), &platformv1.ListServicesRequest{})
		require.NoError(t, err)
		got := make(map[string]platformv1.ServiceStatus, len(resp.GetServices()))
		for _, info := range resp.GetServices() {
			got[info.GetName()] = info.GetStatus()
		}
		return got
	}
	running := platformv1.ServiceStatus_SERVICE_STATUS_RUNNING
	stopped := platformv1.ServiceStatus_SERVICE_STATUS_STOPPED

	assert.Equal(t, map[string]platformv1.ServiceStatus{"tpm": running, "dns": stopped}, listed())
	assert.Equal(t, running, serviceStatusOf(t, svc, platformv1.ServiceType_SERVICE_TYPE_TPM))

	tpmUp.Store(false)
	assert.Equal(t, stopped, listed()["tpm"], "a subsystem that goes down is listed stopped")
	assert.Equal(t, stopped, serviceStatusOf(t, svc, platformv1.ServiceType_SERVICE_TYPE_TPM))

	tpmUp.Store(true)
	assert.Equal(t, running, listed()["tpm"], "and running again when its probe says so")
}

func serviceStatusOf(t *testing.T, svc *Service, svcType platformv1.ServiceType) platformv1.ServiceStatus {
	t.Helper()
	resp, err := svc.GetServiceStatus(context.Background(), &platformv1.GetServiceStatusRequest{Service: svcType})
	require.NoError(t, err)
	return resp.GetService().GetStatus()
}

// removedVerbs maps each service verb row daemon (#3329) removed to its gRPC
// method and its QUIC opcode, which stays reserved. Every service those verbs
// could name belongs to the platformd process and refused all three.
var removedVerbs = map[string]struct {
	method string
	opcode byte
}{
	"start":   {method: "/platform.v1.PlatformDaemon/StartService", opcode: 0x8D},
	"stop":    {method: "/platform.v1.PlatformDaemon/StopService", opcode: 0x8E},
	"restart": {method: "/platform.v1.PlatformDaemon/RestartService", opcode: 0x8F},
}

// removedVerbTransport sends one removed verb for the "tpm" service over one
// transport and fails unless the transport answers that it has no such
// operation.
type removedVerbTransport func(t *testing.T, svc *Service, verb string)

// grpcDaemonOver serves svc's PlatformDaemon on lis and dials it.
func grpcDaemonOver(t *testing.T, svc *Service, lis net.Listener, target string) *grpc.ClientConn {
	t.Helper()
	server := grpc.NewServer()
	platformv1.RegisterPlatformDaemonServer(server, svc)
	served := make(chan error, 1)
	go func() { served <- server.Serve(lis) }()
	t.Cleanup(func() {
		server.Stop()
		// Stop can win the race with Serve's start; Serve then returns ErrServerStopped, its other clean-shutdown result.
		if err := <-served; !errors.Is(err, grpc.ErrServerStopped) {
			assert.NoError(t, err)
		}
	})

	// Local credentials refuse any dial that is not loopback or a Unix socket.
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(local.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	return conn
}

// assertGRPCVerbAbsent invokes the removed method by name, as a client built
// from an older descriptor would, and requires the server not to know it.
func assertGRPCVerbAbsent(t *testing.T, conn *grpc.ClientConn, verb string) {
	t.Helper()
	method := removedVerbs[verb].method
	err := conn.Invoke(context.Background(), method,
		&platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_TPM},
		&platformv1.GetServiceStatusResponse{})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "%s: %v", method, err)
}

var removedVerbTransports = map[string]removedVerbTransport{
	"gRPC": func(t *testing.T, svc *Service, verb string) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		assertGRPCVerbAbsent(t, grpcDaemonOver(t, svc, lis, lis.Addr().String()), verb)
	},
	"Unix": func(t *testing.T, svc *Service, verb string) {
		// A short directory keeps the socket path under the sun_path limit.
		dir, err := os.MkdirTemp("", "svclife")
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
		socket := filepath.Join(dir, "d.sock")
		lis, err := net.Listen("unix", socket)
		require.NoError(t, err)
		assertGRPCVerbAbsent(t, grpcDaemonOver(t, svc, lis, "unix://"+socket), verb)
	},
	"REST": func(t *testing.T, svc *Service, verb string) {
		server, err := NewRESTServer(DefaultConfig(), svc, slog.New(slog.NewTextHandler(io.Discard, nil)))
		require.NoError(t, err)
		allowServiceRoutes(t, server)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, servicesRequest(http.MethodPost, "/api/v1/services/tpm/"+verb, nil))
		assert.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, rec.Code,
			"POST /api/v1/services/tpm/%s answered %d: %s", verb, rec.Code, rec.Body.String())
	},
	"QUIC": func(t *testing.T, svc *Service, verb string) {
		h := newTestQUICServiceHandler(logging.DefaultLogger())
		h.daemonService = svc
		payload, err := quicwire.EncodePayload(QUICDaemonServiceRequest{Name: "tpm"})
		require.NoError(t, err)
		opcode := removedVerbs[verb].opcode
		resp := h.HandleRequest(context.Background(), &quicwire.Request{Opcode: opcode, Payload: payload})
		require.NotNil(t, resp)
		// A reserved byte has no permission, so it is refused as unclassified
		// before any handler could run.
		assert.Equal(t, quicwire.StatusPermissionDenied, resp.Status, "opcode 0x%02X", opcode)
		assert.Equal(t, quic.ErrOperationNotClassified{Opcode: opcode}.Error(), string(resp.Payload))
	},
	"MCP": func(t *testing.T, svc *Service, verb string) {
		provider := NewMCPServiceProvider(&MCPServiceProviderConfig{HealthService: svc, Logger: testLogger()})
		tool := "platform_daemon_" + verb + "_service"
		// The name is not registered, so no handler could run it.
		registry := mcp.NewToolRegistry(provider, logging.DefaultLogger())
		_, err := registry.ExecuteTool(context.Background(), tool, map[string]interface{}{"name": "tpm"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown tool")
		// A client sends tools/call, which AuthorizeTool answers before the
		// registry: a name with no permission entry is refused fail-closed
		// as unclassified, -32603, and the IAM PEP is never asked.
		resp, checks := callMCPToolAs(t, provider, "daemon:write", mcpTestTenant, tool,
			map[string]interface{}{"name": "tpm"})
		assert.Zero(t, checks, "the IAM PEP decided the removed tool %s", tool)
		require.NotNil(t, resp.Error, "tools/call %s answered %v, want an error", tool, resp.Result)
		assert.Equal(t, mcpwire.InternalError, resp.Error.Code)
		assert.Equal(t, "tool '"+tool+"' has no permission mapping and cannot be authorized", resp.Error.Message)
	},
}

// TestServiceVerbs_AbsentOnEveryTransport pins row daemon (#3329): no
// transport offers start, stop or restart, and asking for one leaves the
// service as it was.
func TestServiceVerbs_AbsentOnEveryTransport(t *testing.T) {
	for transport, send := range removedVerbTransports {
		for verb := range removedVerbs {
			t.Run(transport+"/"+verb, func(t *testing.T) {
				svc, err := NewService(DefaultConfig())
				require.NoError(t, err)
				require.NoError(t, svc.RegisterService(newOwnedService("tpm", true)))

				send(t, svc, verb)

				resp, err := svc.GetServiceStatus(context.Background(),
					&platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_TPM})
				require.NoError(t, err)
				assert.Equal(t, platformv1.ServiceStatus_SERVICE_STATUS_RUNNING, resp.GetService().GetStatus())
			})
		}
	}
}
