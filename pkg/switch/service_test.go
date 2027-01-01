package switchmgmt

import (
	"context"
	"errors"
	"log/slog"
	"testing"
)

// closeErrExecutor is an SSHExecutor whose Close fails with closeErr.
type closeErrExecutor struct {
	closeErr error
	closed   bool
}

func (c *closeErrExecutor) Execute(context.Context, string) (string, error) { return "", nil }

func (c *closeErrExecutor) Close() error {
	c.closed = true
	return c.closeErr
}

func TestService_Close(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	t.Run("returns the close error of a failing manager", func(t *testing.T) {
		failing := &closeErrExecutor{closeErr: errFakeRemote}
		healthy := &closeErrExecutor{}
		svc := &Service{
			managers: map[string]Manager{
				"bad":  &sshManager{executor: failing},
				"good": &sshManager{executor: healthy},
			},
			logger: logger,
		}
		if err := svc.Close(); !errors.Is(err, errFakeRemote) {
			t.Fatalf("Close() = %v, want %v", err, errFakeRemote)
		}
		if !failing.closed || !healthy.closed {
			t.Fatal("expected every manager to be closed despite the failure")
		}
	})
	t.Run("returns nil when every manager closes", func(t *testing.T) {
		svc := &Service{
			managers: map[string]Manager{"good": &sshManager{executor: &closeErrExecutor{}}},
			logger:   logger,
		}
		if err := svc.Close(); err != nil {
			t.Fatalf("Close() = %v, want nil", err)
		}
	})
}
