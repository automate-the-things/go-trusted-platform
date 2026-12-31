package switchmgmt

import (
	"context"
	"errors"
	"log/slog"
	"testing"
)

// unconnectableConfig has no SSH key, so NewSSHExecutor rejects it before
// any connection is attempted.
func unconnectableConfig() *Config {
	return &Config{Host: "192.0.2.1", Port: 22, User: "admin"}
}

func TestEnsureConnected(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	tests := []struct {
		name    string
		connect func(existing SSHExecutor) (SSHExecutor, error)
	}{
		{
			name: "sshManager",
			connect: func(existing SSHExecutor) (SSHExecutor, error) {
				m := &sshManager{config: unconnectableConfig(), logger: logger, executor: existing}
				err := m.ensureConnected(context.Background())
				return m.executor, err
			},
		},
		{
			name: "ciscoNexusConfigurator",
			connect: func(existing SSHExecutor) (SSHExecutor, error) {
				c := &ciscoNexusConfigurator{config: unconnectableConfig(), logger: logger, executor: existing}
				err := c.ensureConnected(context.Background())
				return c.executor, err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/keeps an existing executor", func(t *testing.T) {
			existing := &closeErrExecutor{}
			got, err := tt.connect(existing)
			if err != nil {
				t.Fatalf("ensureConnected() error = %v", err)
			}
			if got != existing {
				t.Fatal("expected the existing executor to be kept")
			}
		})
		t.Run(tt.name+"/propagates the connection error", func(t *testing.T) {
			got, err := tt.connect(nil)
			var connErr ErrSSHConnectionFailed
			if !errors.As(err, &connErr) {
				t.Fatalf("expected ErrSSHConnectionFailed, got %T %v", err, err)
			}
			if got != nil {
				t.Fatal("expected no executor to be stored on failure")
			}
		})
	}
}
