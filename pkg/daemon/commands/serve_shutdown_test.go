package commands

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestServeShutdowner_SignalsTheServeLoop pins that POST /platform/shutdown
// in the serve command reaches the serve loop: the adapter sends SIGTERM on
// the loop's signal channel, so the coordinated stop runs as on a signal,
// and a second request while a stop is pending does not block.
func TestServeShutdowner_SignalsTheServeLoop(t *testing.T) {
	ctx := context.Background()
	sig := make(chan os.Signal, 1)
	s := platformShutdowner(sig)

	resp, err := s.Shutdown(ctx, &platformv1.ShutdownRequest{Graceful: true})
	require.NoError(t, err)
	require.NotNil(t, resp.GetStatus())
	require.True(t, resp.GetStatus().GetSuccess())

	select {
	case got := <-sig:
		require.Equal(t, syscall.SIGTERM, got)
	default:
		t.Fatal("the shutdowner did not signal the serve loop")
	}

	// A stop already pending: the channel is full, Shutdown must not block.
	sig <- syscall.SIGTERM
	done := make(chan error, 1)
	go func() {
		_, err := s.Shutdown(ctx, &platformv1.ShutdownRequest{Graceful: true})
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown blocked on a full signal channel")
	}
}

// blockingWebServer finishes its Shutdown only once every server of the
// barrier has started its own, so a one-by-one drain never completes.
type blockingWebServer struct {
	barrier  *sync.WaitGroup
	calls    atomic.Int32
	finished atomic.Bool
}

func (b *blockingWebServer) Shutdown() {
	b.calls.Add(1)
	b.barrier.Done()
	b.barrier.Wait()
	time.Sleep(20 * time.Millisecond)
	b.finished.Store(true)
}

// TestDrainWebServers pins that every web server is shut down once, all at the
// same time, and has finished before the next step of the stop runs. It runs in
// a synctest bubble, so the fakes' drain time is virtual.
func TestDrainWebServers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		barrier := new(sync.WaitGroup)
		fakes := make([]*blockingWebServer, 3)
		servers := make([]webServer, len(fakes))
		barrier.Add(len(fakes))
		for i := range fakes {
			fakes[i] = &blockingWebServer{barrier: barrier}
			servers[i] = fakes[i]
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			drainWebServers(servers)
			for i, f := range fakes {
				assert.True(t, f.finished.Load(), "server %d was still draining at the next step", i)
				assert.EqualValues(t, 1, f.calls.Load(), "server %d", i)
			}
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the web servers were not drained concurrently")
		}
	})
}

func TestDrainWebServers_Empty(t *testing.T) {
	drainWebServers(nil)
	drainWebServers([]webServer{})
}

// TestServeShutdowner_RefusesUnsupportedOptions pins that the serve
// command's shutdowner refuses a forced or timed stop, which the
// signal-driven serve loop cannot honour, and accepts a graceful one.
func TestServeShutdowner_RefusesUnsupportedOptions(t *testing.T) {
	sig := make(chan os.Signal, 1)
	v, ok := platformShutdowner(sig).(interface {
		ValidateShutdown(*platformv1.ShutdownRequest) error
	})
	require.True(t, ok, "the serve shutdowner must validate shutdown options")

	for _, req := range []*platformv1.ShutdownRequest{
		{Graceful: false},
		{Graceful: true, TimeoutSeconds: 5},
		{Graceful: false, TimeoutSeconds: 5},
	} {
		err := v.ValidateShutdown(req)
		var unsupported errUnsupportedShutdownOption
		require.ErrorAsf(t, err, &unsupported, "request %+v", req)
	}
	require.NoError(t, v.ValidateShutdown(&platformv1.ShutdownRequest{Graceful: true}))
	require.Empty(t, sig, "validation must not signal the serve loop")
}

// TestServeShutdownPolicy_GRPCMatchesREST pins that the daemon's Shutdown
// RPC in the serve command follows the REST policy: an option the serve
// loop cannot honour answers InvalidArgument without signalling the loop,
// and an accepted request signals it, so the process ends.
func TestServeShutdownPolicy_GRPCMatchesREST(t *testing.T) {
	svc, err := daemon.NewService(daemon.DefaultConfig())
	require.NoError(t, err)
	sig := make(chan os.Signal, 1)
	setServeShutdownPolicy(svc, sig)
	ctx := context.Background()

	for _, req := range []*platformv1.ShutdownRequest{
		{Graceful: false},
		{Graceful: true, TimeoutSeconds: 5},
	} {
		_, err := svc.Shutdown(ctx, req)
		require.Equalf(t, codes.InvalidArgument, status.Code(err), "request %+v: %v", req, err)
		require.Empty(t, sig, "a refused gRPC shutdown must not signal the serve loop")
	}

	statusResp, err := svc.GetStatus(ctx, &platformv1.GetStatusRequest{})
	require.NoError(t, err)
	require.NotEqual(t, platformv1.SystemStatus_SYSTEM_STATUS_SHUTTING_DOWN, statusResp.GetStatus(), "a refused gRPC shutdown must leave the node running")

	resp, err := svc.Shutdown(ctx, &platformv1.ShutdownRequest{Graceful: true})
	require.NoError(t, err)
	require.True(t, resp.GetStatus().GetSuccess())
	select {
	case got := <-sig:
		require.Equal(t, syscall.SIGTERM, got)
	default:
		t.Fatal("an accepted gRPC shutdown must signal the serve loop")
	}

	setServeShutdownPolicy(nil, sig) // a nil service is a no-op
}

// TestShutdown_SwitchesCloseBeforeStop pins the shutdown order: the switch
// service closes before the daemon stops its transports, and both errors
// come back to the caller.
func TestShutdown_SwitchesCloseBeforeStop(t *testing.T) {
	var order []string
	closeErr, stopErr := stopWithSwitchesFirst(context.Background(),
		func() error { order = append(order, "switches"); return errors.New("close") },
		func(context.Context) error { order = append(order, "stop"); return errors.New("stop") })
	require.Equal(t, []string{"switches", "stop"}, order)
	require.EqualError(t, closeErr, "close")
	require.EqualError(t, stopErr, "stop")
}

// TestShutdown_StopBlockedOnSwitchesFinishes models a graceful transport
// stop that waits on a switch RPC stalled in SSH: the RPC returns only once
// the switch service closed. With the switch close first, the stop finishes.
func TestShutdown_StopBlockedOnSwitchesFinishes(t *testing.T) {
	switchesClosed := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = stopWithSwitchesFirst(context.Background(),
			func() error { close(switchesClosed); return nil },
			func(context.Context) error { <-switchesClosed; return nil })
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon stop waited forever on a switch RPC")
	}
}

// TestShutdown_NoSwitchServiceStillStops pins that without a switch service
// the daemon still stops.
func TestShutdown_NoSwitchServiceStillStops(t *testing.T) {
	stopped := false
	closeErr, stopErr := stopWithSwitchesFirst(context.Background(), nil,
		func(context.Context) error { stopped = true; return nil })
	require.True(t, stopped)
	require.NoError(t, closeErr)
	require.NoError(t, stopErr)
}

type orderedWebServer struct{ order *[]string }

func (w orderedWebServer) Run() error { return nil }

// Run never serves: the tests using blockingWebServer only stop it.
func (w *blockingWebServer) Run() error { return nil }

func (w orderedWebServer) Ready() <-chan struct{} { return nil }

// Ready stays open: the tests using blockingWebServer only stop it.
func (w *blockingWebServer) Ready() <-chan struct{} { return nil }

func (w orderedWebServer) Shutdown() { *w.order = append(*w.order, "web") }

// TestServeStop_StopsEverythingOnceInOrder pins the stop a failed startup step
// and a signal share: web servers, Noise, switches, daemon, each one time, and
// an error in one does not keep the next from stopping.
func TestServeStop_StopsEverythingOnceInOrder(t *testing.T) {
	var order []string
	step := func(name string) error { order = append(order, name); return errors.New(name) }
	stop := &serveStop{
		logger:        newTestLogger(),
		webServers:    []webServer{orderedWebServer{&order}},
		stopNoise:     func(context.Context) error { return step("noise") },
		closeSwitches: func() error { return step("switches") },
		stopDaemon:    func(context.Context) error { return step("daemon") },
	}
	stop.run(context.Background())
	stop.run(context.Background()) // the deferred call after a clean shutdown
	require.Equal(t, []string{"web", "noise", "switches", "daemon"}, order)
}

// TestRunWithWebservices_DefersStopOnceStarted pins that no startup step can
// return between the daemon's start and the deferred stop. It reads the source,
// because running runWithWebservices needs a fully constructed application.
func TestRunWithWebservices_DefersStopOnceStarted(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "serve.go", nil, 0)
	require.NoError(t, err)
	fn, ok := file.Scope.Lookup("runWithWebservices").Decl.(*ast.FuncDecl)
	require.True(t, ok)

	calls := func(n ast.Node, receiver, method string) bool {
		found := false
		ast.Inspect(n, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == method {
				id, ok := sel.X.(*ast.Ident)
				found = found || ok && id.Name == receiver
			}
			return !found
		})
		return found
	}
	returns := func(n ast.Node) bool {
		found := false
		ast.Inspect(n, func(n ast.Node) bool {
			_, ok := n.(*ast.ReturnStmt)
			found = found || ok
			return !found
		})
		return found
	}

	started := false
	for _, stmt := range fn.Body.List {
		if !started {
			started = calls(stmt, "platformDaemon", "Start")
			continue
		}
		if d, ok := stmt.(*ast.DeferStmt); ok && calls(d, "stop", "run") {
			return
		}
		require.False(t, returns(stmt), "a startup step returns before the stop is deferred")
	}
	t.Fatal("runWithWebservices does not defer stop.run after the daemon started")
}
