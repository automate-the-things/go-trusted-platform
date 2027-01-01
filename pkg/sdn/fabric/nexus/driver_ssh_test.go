package nexus

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/fabric"
	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport/transporttest"
)

var (
	errCommand = errors.New("command failed")
	errClose   = errors.New("close failed")
)

// fakeSession is a transport's session in memory. It records the commands it
// is given and answers them from a table.
type fakeSession struct {
	answers map[string]transport.Result
	ran     []string
	// cancel, when set, ends the caller's context after the first command.
	cancel context.CancelFunc
	// drop leaves the last result out.
	drop bool
	// block, when set, holds every call until it is closed.
	block    chan struct{}
	inUse    atomic.Int32
	overlap  atomic.Bool
	entered  chan struct{}
	closeErr error
	closed   int
}

func (s *fakeSession) Execute(ctx context.Context, commands []string) ([]transport.Result, error) {
	if s.inUse.Add(1) > 1 {
		s.overlap.Store(true)
	}
	defer s.inUse.Add(-1)
	if s.block != nil {
		s.entered <- struct{}{}
		<-s.block
	}
	results := make([]transport.Result, 0, len(commands))
	for _, command := range commands {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		s.ran = append(s.ran, command)
		if s.cancel != nil {
			s.cancel()
		}
		result := s.answers[command]
		result.Command = command
		results = append(results, result)
	}
	if s.drop {
		results = results[:len(results)-1]
	}
	return results, nil
}

func (s *fakeSession) Close() error {
	s.closed++
	return s.closeErr
}

// fakeTransport gives its session to every target it is asked for.
type fakeTransport struct {
	sess    *fakeSession
	err     error
	targets []transport.Target
}

func (f *fakeTransport) Open(_ context.Context, target transport.Target) (transport.Session, error) {
	f.targets = append(f.targets, target)
	if f.err != nil {
		return nil, f.err
	}
	return f.sess, nil
}

// secondName is the name the tests register a second transport by.
const secondName = "second"

// second is that transport. It is registered once for the process, as a
// plug-in is, and opens whatever session the test gives it.
var second = func() *fakeTransport {
	f := &fakeTransport{}
	if err := transport.Register(secondName, f); err != nil {
		panic(err)
	}
	return f
}()

// driverOver returns a driver of cfg whose transport is carrier.
func driverOver(cfg fabric.SwitchConfig, carrier transport.Transport) *nexusDriver {
	return &nexusDriver{
		config:  cfg,
		logger:  testLogger(),
		carrier: carrier,
	}
}

// switchConfigFor is the fabric's configuration of the switch behind target.
func switchConfigFor(target transport.Target) fabric.SwitchConfig {
	return fabric.SwitchConfig{
		ID:             target.PinOwner,
		Vendor:         vendorName,
		MgmtIP:         target.Host,
		SSHPort:        target.Port,
		SSHUser:        target.User,
		SSHKeyPath:     target.KeyPath,
		KnownHostsPath: target.KnownHostsPath,
	}
}

// TestDriver_TransportByName reaches the switch over the transport its config
// names, and the driver is the same one.
func TestDriver_TransportByName(t *testing.T) {
	sess := &fakeSession{}
	second.sess, second.targets = sess, nil
	cfg := testSwitchConfig()
	cfg.Transport = secondName
	drv, err := NewDriver(cfg, testLogger())
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	ctx := context.Background()
	if err := drv.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if err := drv.DisablePort(ctx, fabric.PortRef{SwitchID: cfg.ID, Port: "Ethernet1/3"}); err != nil {
		t.Fatalf("DisablePort: %v", err)
	}
	if err := drv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(second.targets) != 1 || second.targets[0].Host != cfg.MgmtIP || second.targets[0].PinOwner != cfg.ID {
		t.Fatalf("the second transport was asked for %+v, want the one switch", second.targets)
	}
	want := []string{
		"show running-config interface Ethernet1/3",
		"configure terminal", "interface Ethernet1/3", "  shutdown", "end",
	}
	if !slices.Equal(sess.ran, want) {
		t.Fatalf("the switch was sent %q, want %q", sess.ran, want)
	}
}

// TestNewDriver_UnknownTransportRefused refuses the name when the driver is
// made, before anything is dialed.
func TestNewDriver_UnknownTransportRefused(t *testing.T) {
	cfg := testSwitchConfig()
	cfg.Transport = "carrier-pigeon"
	drv, err := NewDriver(cfg, testLogger())
	var unknown transport.ErrUnknownTransport
	if !errors.As(err, &unknown) || unknown.Name != cfg.Transport {
		t.Fatalf("NewDriver() error = %T %v, want ErrUnknownTransport", err, err)
	}
	if drv != nil {
		t.Fatal("NewDriver() gave a driver with the error")
	}
}

// TestDriver_UsesTheTransport runs the driver against a switch behind the SSH
// transport: every command reaches the switch, and they are the commands the
// driver sent when it had an SSH session of its own.
func TestDriver_UsesTheTransport(t *testing.T) {
	sw := transporttest.NewSSHSwitch(t, map[string]transporttest.Answer{
		"show version | head 1": {Stdout: "Cisco Nexus Operating System (NX-OS) Software"},
	})
	cfg := switchConfigFor(sw.Target())
	drv, err := NewDriver(cfg, testLogger())
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	ctx := context.Background()
	port := fabric.PortRef{SwitchID: cfg.ID, Port: "Ethernet1/3"}
	steps := []struct {
		name string
		run  func() error
	}{
		{"Connect", func() error { return drv.Connect(ctx) }},
		{"Ping", func() error { return drv.Ping(ctx) }},
		{"EnsureVLAN", func() error { return drv.EnsureVLAN(ctx, 200, "storage") }},
		{"EnsureLAG", func() error {
			return drv.EnsureLAG(ctx, fabric.LAGConfig{
				ID: "lag-1", PortChannelID: 10, MCLAG: true, LACPMode: "active",
				Members: []fabric.PortRef{{SwitchID: cfg.ID, Port: "Ethernet1/1"}},
			})
		}},
		{"SetPortAccess", func() error { return drv.SetPortAccess(ctx, port, 200, 9000) }},
		{"SetPortTrunk", func() error { return drv.SetPortTrunk(ctx, port, []uint16{200, 100}, 100, 9000) }},
		{"DisablePort", func() error { return drv.DisablePort(ctx, port) }},
		{"Close", drv.Close},
	}
	for _, step := range steps {
		if err := step.run(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
	}

	want := []string{
		"show version | head 1",
		"show vlan id 200",
		"configure terminal", "vlan 200", "  name storage", "end",
		"show port-channel summary",
		"configure terminal", "interface port-channel10", "  switchport", "  vpc 10",
		"interface Ethernet1/1", "  channel-group 10 mode active", "end",
		"show running-config interface Ethernet1/3",
		"configure terminal", "interface Ethernet1/3", "  switchport", "  switchport mode access",
		"  switchport access vlan 200", "  mtu 9000", "  no shutdown", "end",
		"show running-config interface Ethernet1/3",
		"configure terminal", "interface Ethernet1/3", "  switchport", "  switchport mode trunk",
		"  switchport trunk allowed vlan 100,200", "  switchport trunk native vlan 100",
		"  mtu 9000", "  no shutdown", "end",
		"show running-config interface Ethernet1/3",
		"configure terminal", "interface Ethernet1/3", "  shutdown", "end",
	}
	seen := sw.Observe()
	if !slices.Equal(seen.Commands, want) {
		t.Errorf("commands on the wire = %q\nwant %q", seen.Commands, want)
	}
	if seen.Connections != 1 {
		t.Errorf("connections = %d, want 1", seen.Connections)
	}
}

// TestDriver_PinOwnerIsTheSwitchID shows that the pin is looked up under the
// switch's ID: with another ID the same store holds no pin of the switch, and
// it is not dialed.
func TestDriver_PinOwnerIsTheSwitchID(t *testing.T) {
	sw := transporttest.NewSSHSwitch(t, nil)
	cfg := switchConfigFor(sw.Target())

	other := cfg
	other.ID = "leaf-9"
	drv, err := NewDriver(other, testLogger())
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	err = drv.Connect(context.Background())
	var exec ErrCommandExec
	if !errors.As(err, &exec) || exec.Command != "connect" {
		t.Fatalf("Connect = %v, want ErrCommandExec{Command: connect}", err)
	}
	var noPin transport.ErrNoPin
	if !errors.As(err, &noPin) || noPin.Owner != "leaf-9" {
		t.Fatalf("Connect = %v, want ErrNoPin for the switch's ID", err)
	}
	if err := drv.Ping(context.Background()); !errors.As(err, new(ErrNotConnected)) {
		t.Errorf("Ping after a refused Connect = %v, want ErrNotConnected", err)
	}
	if seen := sw.Observe(); seen.Connections != 0 {
		t.Fatalf("connections = %d, want none to a switch without a pin", seen.Connections)
	}

	drv, err = NewDriver(cfg, testLogger())
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	if err := drv.Connect(context.Background()); err != nil {
		t.Fatalf("Connect with the pin's owner as the ID: %v", err)
	}
	if err := drv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestDriver_ImpostorRefused shows that a switch with another host key than
// the pinned one gets no credential and no command.
func TestDriver_ImpostorRefused(t *testing.T) {
	sw := transporttest.NewSSHSwitch(t, nil)
	drv, err := NewDriver(switchConfigFor(sw.ImpostorTarget()), testLogger())
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	err = drv.Connect(context.Background())
	var failed transport.ErrConnectionFailed
	if !errors.As(err, &failed) {
		t.Fatalf("Connect = %v, want ErrConnectionFailed", err)
	}
	if seen := sw.Observe(); seen.Credentials != 0 || len(seen.Commands) != 0 {
		t.Errorf("the impostor saw %d credentials and the commands %q", seen.Credentials, seen.Commands)
	}
}

func TestDriver_ConnectErrors(t *testing.T) {
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(garbage, []byte("not a pem key"), 0o600); err != nil {
		t.Fatalf("write garbage key: %v", err)
	}
	missing := filepath.Join(dir, "missing.pem")
	target := transporttest.NewSSHSwitch(t, nil).Target()
	blocked := filepath.Join(garbage, "known_hosts")

	tests := []struct {
		name   string
		change func(*fabric.SwitchConfig)
		is     func(error) bool
	}{
		{
			name:   "no key path",
			change: func(c *fabric.SwitchConfig) { c.SSHKeyPath = "" },
			is: func(err error) bool {
				var e ErrInvalidConfig
				return errors.As(err, &e) && e.Reason == "ssh-key-path: must be set"
			},
		},
		{
			name:   "no known-hosts path",
			change: func(c *fabric.SwitchConfig) { c.KnownHostsPath = "" },
			is: func(err error) bool {
				var e ErrInvalidConfig
				return errors.As(err, &e) &&
					e.Reason == "known-hosts-path: must be set; switch SSH requires pinned host keys"
			},
		},
		{
			name:   "key file missing",
			change: func(c *fabric.SwitchConfig) { c.SSHKeyPath = missing },
			is: func(err error) bool {
				var e ErrSSHKeyLoad
				return errors.As(err, &e) && e.Path == missing && errors.Is(err, os.ErrNotExist)
			},
		},
		{
			name:   "key file not PEM",
			change: func(c *fabric.SwitchConfig) { c.SSHKeyPath = garbage },
			is: func(err error) bool {
				var e ErrSSHKeyLoad
				return errors.As(err, &e) && e.Path == garbage && e.Cause != nil
			},
		},
		{
			name:   "pin store under a regular file",
			change: func(c *fabric.SwitchConfig) { c.KnownHostsPath = blocked },
			is: func(err error) bool {
				var e ErrSSHKeyLoad
				return errors.As(err, &e) && e.Path == blocked && e.Cause != nil
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := switchConfigFor(target)
			tc.change(&cfg)
			drv, err := NewDriver(cfg, testLogger())
			if err != nil {
				t.Fatalf("NewDriver: %v", err)
			}
			if err := drv.Connect(context.Background()); !tc.is(err) {
				t.Fatalf("Connect = %v (%T)", err, err)
			}
			if err := drv.Ping(context.Background()); !errors.As(err, new(ErrNotConnected)) {
				t.Errorf("Ping after a failed Connect = %v, want ErrNotConnected", err)
			}
		})
	}
}

// TestConnectError_OtherField keeps the name of a field that has no setting
// of its own in a fabric.
func TestConnectError_OtherField(t *testing.T) {
	err := connectError(transport.ErrInvalidTarget{Field: "certificate", Reason: "must be set"})
	var invalid ErrInvalidConfig
	if !errors.As(err, &invalid) || invalid.Reason != "certificate: must be set" {
		t.Fatalf("connectError = %v", err)
	}
}

// TestDriver_ReconnectOpensANewSession shows that a closed driver does not
// take its ended session for a live one.
func TestDriver_ReconnectOpensANewSession(t *testing.T) {
	carrier := &fakeTransport{sess: &fakeSession{}}
	d := driverOver(testSwitchConfig(), carrier)
	ctx := context.Background()
	for range 2 {
		if err := d.Connect(ctx); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		if err := d.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
	if len(carrier.targets) != 2 || carrier.sess.closed != 2 {
		t.Fatalf("sessions opened = %d, closed = %d, want 2 and 2", len(carrier.targets), carrier.sess.closed)
	}
}

func TestDriver_Close(t *testing.T) {
	for _, want := range []error{nil, errClose} {
		sess := &fakeSession{closeErr: want}
		d := driverOver(testSwitchConfig(), &fakeTransport{sess: sess})
		if err := d.Connect(context.Background()); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		if err := d.Close(); !errors.Is(err, want) {
			t.Fatalf("Close = %v, want %v", err, want)
		}
		if err := d.Ping(context.Background()); !errors.As(err, new(ErrNotConnected)) {
			t.Errorf("Ping after Close = %v, want ErrNotConnected", err)
		}
		// A second Close does not touch the ended session.
		if err := d.Close(); err != nil || sess.closed != 1 {
			t.Errorf("second Close = %v, session closed %d times", err, sess.closed)
		}
	}
}

func TestSessionExecutor_Execute(t *testing.T) {
	sess := &fakeSession{answers: map[string]transport.Result{
		"show vlan id 100":  {Stdout: []byte("100  data  active")},
		"show vlan id 4000": {Stdout: []byte("% Invalid"), Stderr: []byte("bad id"), Err: errCommand},
	}}
	exec := newSessionExecutor(sess)

	stdout, stderr, err := exec.Execute(context.Background(), "show vlan id 100")
	if err != nil || stdout != "100  data  active" || stderr != "" {
		t.Errorf("Execute = (%q, %q, %v)", stdout, stderr, err)
	}
	stdout, stderr, err = exec.Execute(context.Background(), "show vlan id 4000")
	if !errors.Is(err, errCommand) || stdout != "% Invalid" || stderr != "bad id" {
		t.Errorf("failed Execute = (%q, %q, %v)", stdout, stderr, err)
	}
}

func TestSessionExecutor_ExecuteBatch(t *testing.T) {
	commands := []string{"configure terminal", "vlan 200", "name storage", "end"}
	sess := &fakeSession{answers: map[string]transport.Result{
		"vlan 200":     {Stdout: []byte("ok")},
		"name storage": {Stderr: []byte("refused"), Err: errCommand},
	}}
	results, err := newSessionExecutor(sess).ExecuteBatch(context.Background(), commands)
	if err != nil {
		t.Fatalf("ExecuteBatch: %v", err)
	}
	// A command that fails is reported in its own result, and the batch
	// carries on.
	want := []Result{
		{Command: "configure terminal"},
		{Command: "vlan 200", Stdout: "ok"},
		{Command: "name storage", Stderr: "refused", Err: errCommand},
		{Command: "end"},
	}
	if !slices.Equal(results, want) {
		t.Errorf("results = %+v, want %+v", results, want)
	}
}

func TestSessionExecutor_Cancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := &fakeSession{cancel: cancel}
	results, err := newSessionExecutor(sess).ExecuteBatch(ctx, []string{"configure terminal", "vlan 300", "end"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ExecuteBatch = %v, want context.Canceled", err)
	}
	if len(results) != 1 || results[0].Command != "configure terminal" {
		t.Errorf("results = %+v, want only the command sent before the end", results)
	}
}

// TestSessionExecutor_MissingResult shows that a command without an answer is
// an error and not a success.
func TestSessionExecutor_MissingResult(t *testing.T) {
	exec := newSessionExecutor(&fakeSession{drop: true})
	if _, _, err := exec.Execute(context.Background(), "show vlan id 1"); !errors.Is(err, errNoResult) {
		t.Errorf("Execute = %v, want errNoResult", err)
	}
	if _, err := exec.ExecuteBatch(context.Background(), []string{"a", "b"}); !errors.Is(err, errNoResult) {
		t.Errorf("ExecuteBatch = %v, want errNoResult", err)
	}
}

// TestSessionExecutor_OneCallAtATime holds one call inside the session: a
// second one waits, gives up with its own context and never reaches the
// session meanwhile.
func TestSessionExecutor_OneCallAtATime(t *testing.T) {
	sess := &fakeSession{block: make(chan struct{}), entered: make(chan struct{}, 2)}
	exec := newSessionExecutor(sess)
	first := make(chan error, 1)
	go func() {
		_, _, err := exec.Execute(context.Background(), "first")
		first <- err
	}()
	<-sess.entered

	ctx, cancel := context.WithCancel(context.Background())
	second := make(chan error, 1)
	go func() {
		_, _, err := exec.Execute(ctx, "second")
		second <- err
	}()
	cancel()
	select {
	case err := <-second:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("waiting call = %v, want context.Canceled", err)
		}
	case <-sess.entered:
		t.Error("a second call entered the session while the first was in it")
	}
	close(sess.block)
	if err := <-first; err != nil {
		t.Errorf("first call = %v", err)
	}
	if sess.overlap.Load() {
		t.Error("two calls used the session at once")
	}
}
