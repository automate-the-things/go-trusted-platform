package transporttest

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport"
)

var errRefused = errors.New("refused")

// openFunc is a transport made of its Open.
type openFunc func(context.Context, transport.Target) (transport.Session, error)

func (f openFunc) Open(ctx context.Context, target transport.Target) (transport.Session, error) {
	return f(ctx, target)
}

// editedSession changes what a session's Execute does.
type editedSession struct {
	transport.Session
	execute func(context.Context, []string) ([]transport.Result, error)
}

func (s editedSession) Execute(ctx context.Context, commands []string) ([]transport.Result, error) {
	return s.execute(ctx, commands)
}

// clearSwitch reports the bytes a transport without encryption would send.
type clearSwitch struct{ *SSHSwitch }

func (s clearSwitch) Observe() Observation {
	seen := s.SSHSwitch.Observe()
	seen.Wire = []byte("exec " + showCommand)
	return seen
}

// TestConformance_CatchesABrokenTransport gives each check a transport that
// breaks its demand. A check that lets it pass proves nothing of the others.
func TestConformance_CatchesABrokenTransport(t *testing.T) {
	ssh, err := transport.Get(transport.SSH)
	if err != nil {
		t.Fatalf("Get(%q) = %v", transport.SSH, err)
	}
	// edited opens SSH and changes the session's Execute.
	edited := func(execute func(transport.Session, context.Context, []string) ([]transport.Result, error)) openFunc {
		return func(ctx context.Context, target transport.Target) (transport.Session, error) {
			sess, err := ssh.Open(ctx, target)
			if err != nil {
				return nil, err
			}
			return editedSession{Session: sess, execute: func(ctx context.Context, commands []string) ([]transport.Result, error) {
				return execute(sess, ctx, commands)
			}}, nil
		}
	}
	// credulous reaches the switch whatever the target says of its proof.
	credulous := func(sw *SSHSwitch) transport.Transport {
		return openFunc(func(ctx context.Context, _ transport.Target) (transport.Session, error) {
			return ssh.Open(ctx, sw.Target())
		})
	}
	// late sends the credential and refuses the switch afterwards.
	late := func(sw *SSHSwitch) transport.Transport {
		return openFunc(func(ctx context.Context, _ transport.Target) (transport.Session, error) {
			sess, err := ssh.Open(ctx, sw.Target())
			if err != nil {
				return nil, err
			}
			return nil, errors.Join(errRefused, sess.Close())
		})
	}
	same := func(tr transport.Transport) func(*SSHSwitch) transport.Transport {
		return func(*SSHSwitch) transport.Transport { return tr }
	}

	tests := []struct {
		name   string
		check  func(transport.Transport, Switch) error
		broken func(*SSHSwitch) transport.Transport
		clear  bool
	}{
		{
			name:  "stops at the first failure",
			check: checkResults,
			broken: same(edited(func(sess transport.Session, ctx context.Context, commands []string) ([]transport.Result, error) {
				return sess.Execute(ctx, commands[:2])
			})),
		},
		{
			name:  "hides a failure",
			check: checkResults,
			broken: same(edited(func(sess transport.Session, ctx context.Context, commands []string) ([]transport.Result, error) {
				results, err := sess.Execute(ctx, commands)
				for i := range results {
					results[i].Err = nil
				}
				return results, err
			})),
		},
		{
			name:  "sends a command of its own",
			check: checkNoCommand,
			broken: same(edited(func(sess transport.Session, ctx context.Context, commands []string) ([]transport.Result, error) {
				if _, err := sess.Execute(ctx, []string{"terminal length 0"}); err != nil {
					return nil, err
				}
				return sess.Execute(ctx, commands)
			})),
		},
		{
			name:  "ignores an ended context",
			check: checkEndedContext,
			broken: same(edited(func(sess transport.Session, _ context.Context, commands []string) ([]transport.Result, error) {
				return sess.Execute(context.Background(), commands)
			})),
		},
		{
			name:  "opens with an ended context",
			check: checkOpenEndedContext,
			broken: same(openFunc(func(_ context.Context, target transport.Target) (transport.Session, error) {
				return ssh.Open(context.Background(), target)
			})),
		},
		{
			name:  "answers after it is closed",
			check: checkClose,
			broken: same(edited(func(_ transport.Session, _ context.Context, commands []string) ([]transport.Result, error) {
				return []transport.Result{{Command: commands[0]}}, nil
			})),
		},
		{name: "trusts an impostor", check: checkImpostor, broken: credulous},
		{name: "refuses an impostor too late", check: checkImpostor, broken: late},
		{name: "trusts an unverified switch", check: checkUnproven, broken: credulous},
		{name: "refuses an unverified switch too late", check: checkUnproven, broken: late},
		{name: "ignores the pin's owner", check: checkPinOwner, broken: credulous},
		{name: "sends clear text", check: checkEncrypted, broken: same(ssh), clear: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sw := NewSSHSwitch(t, answers)
			var subject Switch = sw
			if tt.clear {
				subject = clearSwitch{sw}
			}
			if err := tt.check(tt.broken(sw), subject); err == nil {
				t.Fatal("the check passed a transport that breaks its demand")
			}
		})
	}
}
