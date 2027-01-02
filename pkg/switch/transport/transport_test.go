package transport

import (
	"context"
	"errors"
	"testing"
)

// namedTransport is a transport that opens nothing.
type namedTransport struct{ name string }

func (n *namedTransport) Open(context.Context, Target) (Session, error) {
	return nil, ErrConnectionFailed{Host: n.name, Cause: errFakeRemote}
}

func newTestRegistry() *registry {
	return &registry{transports: map[string]Transport{}}
}

func TestRegister_UnknownNameRefused(t *testing.T) {
	for _, name := range []string{"netconf", "", "SSH"} {
		got, err := Get(name)
		var unknown ErrUnknownTransport
		if !errors.As(err, &unknown) || unknown.Name != name {
			t.Fatalf("Get(%q) error = %T %v, want ErrUnknownTransport", name, err, err)
		}
		if got != nil {
			t.Fatalf("Get(%q) gave a transport with the error", name)
		}
	}
}

func TestConfigured(t *testing.T) {
	ssh, err := Get(SSH)
	if err != nil {
		t.Fatalf("Get(%q) error = %v", SSH, err)
	}
	for _, setting := range []string{"", SSH} {
		got, err := Configured(setting)
		if err != nil || got != ssh {
			t.Fatalf("Configured(%q) = %v, %v, want the SSH transport", setting, got, err)
		}
	}
	got, err := Configured("netconf")
	var unknown ErrUnknownTransport
	if !errors.As(err, &unknown) || unknown.Name != "netconf" || got != nil {
		t.Fatalf("Configured() = %v, %T %v, want ErrUnknownTransport", got, err, err)
	}
}

func TestRegister_SecondRegistrationRefused(t *testing.T) {
	r := newTestRegistry()
	first, second := &namedTransport{name: "first"}, &namedTransport{name: "second"}
	if err := r.register("own", first); err != nil {
		t.Fatalf("register() error = %v", err)
	}
	err := r.register("own", second)
	var taken ErrAlreadyRegistered
	if !errors.As(err, &taken) || taken.Name != "own" {
		t.Fatalf("second register() error = %T %v, want ErrAlreadyRegistered", err, err)
	}
	got, err := r.get("own")
	if err != nil || got != Transport(first) {
		t.Fatalf("get() = %v, %v, want the first transport", got, err)
	}
}

func TestRegister_SSHCannotBeReplaced(t *testing.T) {
	err := Register(SSH, &namedTransport{name: "other"})
	var taken ErrAlreadyRegistered
	if !errors.As(err, &taken) {
		t.Fatalf("Register(%q) error = %T %v, want ErrAlreadyRegistered", SSH, err, err)
	}
	got, err := Get(SSH)
	if err != nil {
		t.Fatalf("Get(%q) error = %v", SSH, err)
	}
	if _, ok := got.(*sshTransport); !ok {
		t.Fatalf("Get(%q) = %T, want the SSH transport", SSH, got)
	}
}

func TestRegister_IncompleteRefused(t *testing.T) {
	tests := []struct {
		name      string
		transport Transport
	}{
		{name: "", transport: &namedTransport{}},
		{name: "own", transport: nil},
	}
	for _, tt := range tests {
		r := newTestRegistry()
		err := r.register(tt.name, tt.transport)
		var invalid ErrInvalidRegistration
		if !errors.As(err, &invalid) || invalid.Name != tt.name || invalid.Reason == "" {
			t.Fatalf("register(%q, %v) error = %T %v, want ErrInvalidRegistration", tt.name, tt.transport, err, err)
		}
		if len(r.transports) != 0 {
			t.Fatalf("register(%q, %v) left an entry", tt.name, tt.transport)
		}
	}
}

func TestErrors(t *testing.T) {
	tests := []struct {
		err   error
		want  string
		cause error
	}{
		{err: ErrUnknownTransport{Name: "x"}, want: `switch transport: no transport is registered as "x"`},
		{err: ErrAlreadyRegistered{Name: "x"}, want: `switch transport: "x" is already registered`},
		{err: ErrInvalidRegistration{Name: "x", Reason: "r"}, want: `switch transport: cannot register "x": r`},
		{err: ErrInvalidTarget{Field: "f", Reason: "r"}, want: "switch transport: invalid target: field f: r"},
		{err: ErrKeyLoad{Path: "p", Cause: errFakeRemote}, want: "switch transport: load key p: fake remote failure", cause: errFakeRemote},
		{err: ErrPinStore{Path: "p", Cause: errFakeRemote}, want: "switch transport: open pinned host keys p: fake remote failure", cause: errFakeRemote},
		{err: ErrNoPin{Host: "h", Owner: "o", Cause: errFakeRemote}, want: `switch transport: no pinned host key of h for owner "o": fake remote failure`, cause: errFakeRemote},
		{err: ErrConnectionFailed{Host: "h", Cause: errFakeRemote}, want: "switch transport: connection failed to h: fake remote failure", cause: errFakeRemote},
	}
	for _, tt := range tests {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("%T.Error() = %q, want %q", tt.err, got, tt.want)
		}
		if got := errors.Unwrap(tt.err); !errors.Is(got, tt.cause) {
			t.Errorf("%T unwraps to %v, want %v", tt.err, got, tt.cause)
		}
	}
}
