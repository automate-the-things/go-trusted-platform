package commands

import (
	"context"
	"os"
	"sync"
	"syscall"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformrest "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/platform"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// serveShutdowner answers POST /platform/shutdown in the serve command by
// signalling the serve loop, so the HTTP server, the Noise server and the
// daemon stop through the same coordinated path as on SIGTERM. That stop
// is always graceful with the serve loop's own timeout, so a request for a
// forced or timed stop is refused by ValidateShutdown before any 202.
type serveShutdowner struct{ sig chan<- os.Signal }

// errUnsupportedShutdownOption is returned for a ShutdownRequest option
// the serve loop cannot honour: a forced (graceful: false) or timed stop.
type errUnsupportedShutdownOption struct {
	Option string
}

func (e errUnsupportedShutdownOption) Error() string {
	return "shutdown option " + e.Option + " is not supported: the serve loop always stops gracefully with its own timeout"
}

// ValidateShutdown refuses graceful: false and a non-zero timeoutSeconds,
// which the signal-driven stop cannot honour.
func (s serveShutdowner) ValidateShutdown(req *platformv1.ShutdownRequest) error {
	if req == nil {
		return nil
	}
	if !req.GetGraceful() {
		return errUnsupportedShutdownOption{Option: "graceful=false"}
	}
	if req.GetTimeoutSeconds() != 0 {
		return errUnsupportedShutdownOption{Option: "timeoutSeconds"}
	}
	return nil
}

// Shutdown sends SIGTERM on the serve loop's signal channel without
// blocking; when a stop is already pending it answers success as well.
func (s serveShutdowner) Shutdown(_ context.Context, _ *platformv1.ShutdownRequest) (*platformv1.ShutdownResponse, error) {
	select {
	case s.sig <- syscall.SIGTERM:
	default: // a stop is already pending
	}
	return &platformv1.ShutdownResponse{
		Status: &platformv1.Status{Success: true, Message: "shutdown started"},
	}, nil
}

// platformShutdowner returns the Shutdowner the serve command wires into
// the platform REST router.
func platformShutdowner(sig chan<- os.Signal) platformrest.Shutdowner {
	return serveShutdowner{sig: sig}
}

// setServeShutdownPolicy gives the daemon's Shutdown RPC the same policy as
// POST /platform/shutdown: options the serve loop cannot honour answer
// InvalidArgument with the node running, and an accepted request signals
// the serve loop, so the process ends through the coordinated stop. serve
// calls it before the daemon starts serving.
func setServeShutdownPolicy(svc *daemon.Service, sig chan<- os.Signal) {
	if svc == nil {
		return
	}
	s := serveShutdowner{sig: sig}
	svc.SetShutdownPolicy(s.ValidateShutdown, s.Shutdown)
}

// webServer is the part of webservice.WebServerV1 the serve loop's stop uses.
type webServer interface{ Shutdown() }

// drainWebServers shuts the web servers down concurrently and returns when all
// have finished. Each Shutdown bounds its own wait, and it is called once per
// server because WebServerV1 does not accept a second call.
func drainWebServers(servers []webServer) {
	var wg sync.WaitGroup
	for _, ws := range servers {
		wg.Go(ws.Shutdown)
	}
	wg.Wait()
}

// stopWithSwitchesFirst closes the switch service and then stops the daemon
// transports. Closing the switch connections first interrupts any switch RPC
// stalled in SSH; stopping first would let a graceful transport stop wait on
// that RPC forever, with the Close that frees it never reached. The switch
// close also turns off switch operation admission, so an RPC that arrives, or
// is queued, before the transports stop fails at once instead of dialing a
// new SSH connection. Either func
// may be nil (no switch service, no daemon); the caller logs the errors.
func stopWithSwitchesFirst(ctx context.Context, closeSwitches func() error, stop func(context.Context) error) (closeErr, stopErr error) {
	if closeSwitches != nil {
		closeErr = closeSwitches()
	}
	if stop != nil {
		stopErr = stop(ctx)
	}
	return closeErr, stopErr
}

// serveStop stops what runWithWebservices has running, in the order a clean
// shutdown needs. runWithWebservices defers run as soon as the daemon has
// started, so a startup step that fails later stops the daemon before the
// application it uses is closed.
type serveStop struct {
	logger        *logging.Logger
	webServers    []webServer
	stopNoise     func(context.Context) error // nil when the server is not running
	closeSwitches func() error                // nil when there is no switch service
	stopDaemon    func(context.Context) error
	done          bool
}

// run stops everything once; a second call does nothing.
func (s *serveStop) run(ctx context.Context) {
	if s.done {
		return
	}
	s.done = true

	// The web handlers use the switches and the daemon, so drain them first.
	drainWebServers(s.webServers)

	if s.stopNoise != nil {
		if err := s.stopNoise(ctx); err != nil {
			s.logger.Warn("failed to stop Noise bootstrap server", "error", err)
		}
	}

	closeErr, stopErr := stopWithSwitchesFirst(ctx, s.closeSwitches, s.stopDaemon)
	if closeErr != nil {
		s.logger.Warn("Error closing the switch service", "error", closeErr)
	}
	if stopErr != nil {
		s.logger.Warn("Error stopping platform daemon", "error", stopErr)
	}
}
