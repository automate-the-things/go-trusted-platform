package transport_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport/transporttest"
)

func TestSSH_Conforms(t *testing.T) {
	ssh, err := transport.Get(transport.SSH)
	if err != nil {
		t.Fatalf("Get(%q) = %v", transport.SSH, err)
	}
	transporttest.Conformance(t, transporttest.Subject{
		Transport: ssh,
		NewSwitch: func(tb testing.TB, answers map[string]transporttest.Answer) transporttest.Switch {
			return transporttest.NewSSHSwitch(tb, answers)
		},
	})
}

// TestSSH_NoPinNoDial shows that a switch without a pin is never connected
// to, whichever way the pin is missing.
func TestSSH_NoPinNoDial(t *testing.T) {
	tests := []struct {
		name   string
		target func(*transporttest.SSHSwitch) transport.Target
		is     func(error) bool
	}{
		{
			name: "no pin store is named",
			target: func(sw *transporttest.SSHSwitch) transport.Target {
				target := sw.Target()
				target.KnownHostsPath = ""
				return target
			},
			is: func(err error) bool {
				var invalid transport.ErrInvalidTarget
				return errors.As(err, &invalid) && invalid.Field == "known_hosts_path"
			},
		},
		{
			name:   "the store has no pin of the switch",
			target: (*transporttest.SSHSwitch).UnprovenTarget,
			is: func(err error) bool {
				var noPin transport.ErrNoPin
				return errors.As(err, &noPin) && noPin.Host == "127.0.0.1" && noPin.Owner == transporttest.PinOwner && noPin.Cause != nil
			},
		},
		{
			name: "the pin has another owner",
			target: func(sw *transporttest.SSHSwitch) transport.Target {
				target := sw.Target()
				target.PinOwner = "tor-2"
				return target
			},
			is: func(err error) bool {
				var noPin transport.ErrNoPin
				return errors.As(err, &noPin) && noPin.Owner == "tor-2"
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sw := transporttest.NewSSHSwitch(t, nil)
			ssh := transport.NewSSHWatch()
			sess, err := ssh.Open(context.Background(), tt.target(sw))
			if sess != nil {
				t.Fatal("expected no session")
			}
			if !tt.is(err) {
				t.Fatalf("Open() error = %T %v", err, err)
			}
			if ssh.Dials != 0 {
				t.Fatalf("the transport dialed %d times", ssh.Dials)
			}
			if seen := sw.Observe(); seen.Connections != 0 {
				t.Fatalf("the switch saw %d connections", seen.Connections)
			}
		})
	}
}

func TestSSH_KeyIsDestroyedOnEveryPath(t *testing.T) {
	refused := []struct {
		name   string
		target func(*testing.T, *transporttest.SSHSwitch) transport.Target
		is     func(error) bool
	}{
		{
			name: "the pin store does not open",
			target: func(t *testing.T, sw *transporttest.SSHSwitch) transport.Target {
				parent := filepath.Join(t.TempDir(), "not-a-dir")
				if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
					t.Fatalf("write parent file: %v", err)
				}
				target := sw.Target()
				target.KnownHostsPath = filepath.Join(parent, "known_hosts")
				return target
			},
			is: func(err error) bool { var e transport.ErrPinStore; return errors.As(err, &e) },
		},
		{
			name: "the switch has no pin",
			target: func(_ *testing.T, sw *transporttest.SSHSwitch) transport.Target {
				return sw.UnprovenTarget()
			},
			is: func(err error) bool { var e transport.ErrNoPin; return errors.As(err, &e) },
		},
		{
			name: "the switch is an impostor",
			target: func(_ *testing.T, sw *transporttest.SSHSwitch) transport.Target {
				return sw.ImpostorTarget()
			},
			is: func(err error) bool { var e transport.ErrConnectionFailed; return errors.As(err, &e) },
		},
		{
			name: "the switch refuses the user",
			target: func(_ *testing.T, sw *transporttest.SSHSwitch) transport.Target {
				target := sw.Target()
				target.User = "nobody"
				return target
			},
			is: func(err error) bool { var e transport.ErrConnectionFailed; return errors.As(err, &e) },
		},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			ssh := transport.NewSSHWatch()
			sess, err := ssh.Open(context.Background(), tt.target(t, transporttest.NewSSHSwitch(t, nil)))
			if sess != nil || !tt.is(err) {
				t.Fatalf("Open() = %v, %T %v", sess, err, err)
			}
			wantKeysDestroyed(t, ssh)
		})
	}

	t.Run("the session is closed", func(t *testing.T) {
		ssh := transport.NewSSHWatch()
		sess, err := ssh.Open(context.Background(), transporttest.NewSSHSwitch(t, nil).Target())
		if err != nil {
			t.Fatalf("Open() error = %v", err)
		}
		if len(ssh.Keys) != 1 || ssh.Keys[0].Material == nil {
			t.Fatal("expected the open session to hold its key")
		}
		if err := sess.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		wantKeysDestroyed(t, ssh)
	})
}

// wantKeysDestroyed wants exactly one key loaded, and nothing left of it.
func wantKeysDestroyed(t *testing.T, ssh *transport.SSHWatch) {
	t.Helper()
	if len(ssh.Keys) != 1 {
		t.Fatalf("%d keys were loaded, want 1", len(ssh.Keys))
	}
	if ssh.Keys[0].Material != nil {
		t.Fatal("the private key was not destroyed")
	}
}
