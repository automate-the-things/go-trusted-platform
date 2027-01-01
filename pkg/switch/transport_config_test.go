package switchmgmt

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport/transporttest"
)

// secondName is the name the tests register a second transport by.
const secondName = "second"

// secondTransport is a transport of the test: it is registered as a plug-in
// is, and carries a driver's commands to a table of answers.
type secondTransport struct {
	mu      sync.Mutex
	answers map[string]string
	targets []transport.Target
	ran     []string
	closed  int
}

// second is registered once for the process.
var second = func() *secondTransport {
	s := &secondTransport{}
	if err := transport.Register(secondName, s); err != nil {
		panic(err)
	}
	return s
}()

// reset forgets what an earlier test did and sets the answers.
func (s *secondTransport) reset(answers map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers, s.targets, s.ran, s.closed = answers, nil, nil, 0
}

func (s *secondTransport) Open(_ context.Context, target transport.Target) (transport.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.targets = append(s.targets, target)
	return secondSession{s}, nil
}

type secondSession struct{ t *secondTransport }

func (s secondSession) Execute(_ context.Context, commands []string) ([]transport.Result, error) {
	s.t.mu.Lock()
	defer s.t.mu.Unlock()
	results := make([]transport.Result, 0, len(commands))
	for _, command := range commands {
		s.t.ran = append(s.t.ran, command)
		results = append(results, transport.Result{Command: command, Stdout: []byte(s.t.answers[command])})
	}
	return results, nil
}

func (s secondSession) Close() error {
	s.t.mu.Lock()
	defer s.t.mu.Unlock()
	s.t.closed++
	return nil
}

// TestConfig_NoTransportIsSSH reaches the switch over SSH when its config
// names no transport, and when it names ssh.
func TestConfig_NoTransportIsSSH(t *testing.T) {
	for _, name := range []string{"", transport.SSH} {
		t.Run("transport="+name, func(t *testing.T) {
			second.reset(nil)
			sw := transporttest.NewSSHSwitch(t, nil)
			config := wireConfig(sw)
			config.Transport = name
			m, err := NewManager(config, testSSHLogger())
			if err != nil {
				t.Fatalf("NewManager() error = %v", err)
			}
			if err := errors.Join(m.EnablePort(context.Background(), "Eth1/3"), m.Close()); err != nil {
				t.Fatalf("EnablePort() error = %v", err)
			}
			if seen := sw.Observe(); seen.Connections != 1 || len(seen.Commands) != 1 {
				t.Fatalf("the SSH switch saw %d connections and %q, want one of each", seen.Connections, seen.Commands)
			}
			if len(second.targets) != 0 {
				t.Fatalf("the second transport was asked for %+v", second.targets)
			}
		})
	}
}

// TestConfig_UnknownTransportRefused refuses the name when the manager, the
// configurator or the service is made, for every vendor.
func TestConfig_UnknownTransportRefused(t *testing.T) {
	makers := map[string]func(*Config) error{
		"NewManager": func(c *Config) error {
			_, err := NewManager(c, testSSHLogger())
			return err
		},
		"NewConfigurator": func(c *Config) error {
			_, err := NewConfigurator(c, testSSHLogger())
			return err
		},
		"NewService": func(c *Config) error {
			_, err := NewService([]Config{*c}, testSSHLogger())
			return err
		},
	}
	for name, build := range makers {
		for _, vendor := range []SwitchVendor{VendorCiscoNexus, VendorMemory, VendorNoop} {
			t.Run(name+"/"+string(vendor), func(t *testing.T) {
				config := &Config{
					Name: "core-1", Vendor: vendor, Host: "192.0.2.1", User: "admin", SSHKey: "/key",
				}
				if err := build(config); err != nil {
					t.Fatalf("without a transport: error = %v", err)
				}
				config.Transport = "carrier-pigeon"
				err := build(config)
				var unknown transport.ErrUnknownTransport
				if !errors.As(err, &unknown) || unknown.Name != "carrier-pigeon" {
					t.Fatalf("error = %T %v, want ErrUnknownTransport", err, err)
				}
				if !strings.Contains(err.Error(), "core-1") {
					t.Fatalf("error = %q does not name the switch", err)
				}
			})
		}
	}
}

// TestManager_WorksOverASecondTransport runs both drivers of this package
// over SSH and over a second transport. The drivers are the same and send the
// same commands; only the setting differs.
func TestManager_WorksOverASecondTransport(t *testing.T) {
	ctx := context.Background()
	answers := map[string]string{
		wireSwitchport: "Operational Mode: static access\nAccess Mode VLAN: 100 (provisioning)\n",
		wireVLANs:      "10 storage active\n20 VLAN0020 active\n",
		wireInterfaces: "Eth1/1\nEth1/2\nEth1/3\nEth1/4\n",
	}
	sshAnswers := make(map[string]transporttest.Answer, len(answers))
	for command, stdout := range answers {
		sshAnswers[command] = transporttest.Answer{Stdout: stdout}
	}
	run := func(config *Config) {
		t.Helper()
		m, err := NewManager(config, testSSHLogger())
		if err != nil {
			t.Fatalf("NewManager() error = %v", err)
		}
		if err := m.SetPortVLAN(ctx, "Eth1/3", 100); err != nil {
			t.Fatalf("SetPortVLAN() error = %v", err)
		}
		if vlan, err := m.GetPortVLAN(ctx, "Eth1/3"); err != nil || vlan != 100 {
			t.Fatalf("GetPortVLAN() = %d, %v, want 100", vlan, err)
		}
		c, err := NewConfigurator(config, testSSHLogger())
		if err != nil {
			t.Fatalf("NewConfigurator() error = %v", err)
		}
		if err := errors.Join(c.Configure(ctx, config), c.Verify(ctx, config)); err != nil {
			t.Fatalf("configurator: %v", err)
		}
		if err := errors.Join(m.Close(), c.Close()); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	}

	sw := transporttest.NewSSHSwitch(t, sshAnswers)
	config := wireConfig(sw)
	run(config)
	overSSH := sw.Observe()

	second.reset(answers)
	config.Transport = secondName
	run(config)

	if !slices.Equal(second.ran, overSSH.Commands) {
		t.Fatalf("over the second transport the switch was sent\n%q\nover SSH\n%q", second.ran, overSSH.Commands)
	}
	if len(second.targets) != 2 || second.closed != 2 {
		t.Fatalf("%d sessions opened and %d closed, want 2 of each", len(second.targets), second.closed)
	}
	want := transport.Target{
		Host: config.Host, Port: config.Port, User: config.User,
		KeyPath: config.SSHKey, KnownHostsPath: config.KnownHostsPath, PinOwner: config.Name,
	}
	if second.targets[0] != want || second.targets[1] != want {
		t.Fatalf("the second transport was given %+v, want %+v twice", second.targets, want)
	}
	if seen := sw.Observe(); seen.Connections != overSSH.Connections {
		t.Fatalf("the second transport's run made %d SSH connections", seen.Connections-overSSH.Connections)
	}
}
