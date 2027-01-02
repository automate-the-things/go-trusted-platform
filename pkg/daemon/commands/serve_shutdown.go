package commands

import (
	"context"
	"os"
	"syscall"

	platformrest "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/platform"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// serveShutdowner answers POST /platform/shutdown in the serve command by
// signalling the serve loop, so the HTTP server, the Noise server and the
// daemon stop through the same coordinated path as on SIGTERM. That stop
// is always graceful with the serve loop's own timeout, so a request for a
// forced or timed stop is refused by ValidateShutdown before any 202.
type serveShutdowner struct{ sig chan<- os.Signal }

// ErrUnsupportedShutdownOption is returned for a ShutdownRequest option
// the serve loop cannot honour: a forced (graceful: false) or timed stop.
type ErrUnsupportedShutdownOption struct {
	Option string
}

func (e ErrUnsupportedShutdownOption) Error() string {
	return "shutdown option " + e.Option + " is not supported: the serve loop always stops gracefully with its own timeout"
}

// ValidateShutdown refuses graceful: false and a non-zero timeoutSeconds,
// which the signal-driven stop cannot honour.
func (s serveShutdowner) ValidateShutdown(req *platformv1.ShutdownRequest) error {
	if req == nil {
		return nil
	}
	if !req.GetGraceful() {
		return ErrUnsupportedShutdownOption{Option: "graceful=false"}
	}
	if req.GetTimeoutSeconds() != 0 {
		return ErrUnsupportedShutdownOption{Option: "timeoutSeconds"}
	}
	return nil
}

var _ platformrest.ShutdownValidator = serveShutdowner{}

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
