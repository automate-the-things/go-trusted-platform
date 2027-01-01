package switchmgmt

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport/transporttest"
)

const (
	wireSwitchport = "show interfaces Eth1/3 switchport"
	wireStatus     = "show interfaces Eth1/3 status"
	wireList       = "show interfaces status"
	wireVLANs      = "show vlan brief"
	wireInterfaces = "show interface status"

	wireStatusTable = `Port         Name               Status       Vlan      Duplex  Speed   Type
Eth1/3       node-3             connected    100       full    10G     10Gbase-SR
`
)

// wireConfig is the configuration of the test switch at its real address.
func wireConfig(sw *transporttest.SSHSwitch) *Config {
	target := sw.Target()
	return &Config{
		Name:           target.PinOwner,
		Vendor:         VendorCiscoNexus,
		Host:           target.Host,
		Port:           target.Port,
		User:           target.User,
		SSHKey:         target.KeyPath,
		KnownHostsPath: target.KnownHostsPath,
		VLANs: []VLANConfig{
			{ID: 10, Name: "storage", Description: "Storage network"},
			{ID: 20},
		},
		Ports: []PortConfig{
			{Port: "Eth1/1-2", Mode: "trunk", VLANs: []int{10, 20}, NativeVLAN: 10, MTU: 9216, Description: "uplink"},
			{Port: "Eth1/3", Mode: "access", AccessVLAN: 20},
			{Port: "Eth1/4", Mode: "trunk", VLANs: []int{20}},
		},
	}
}

// TestCommandsOnTheWire runs both interfaces against a switch behind a real
// SSH server and compares each command line that reached it, in order.
func TestCommandsOnTheWire(t *testing.T) {
	ctx := context.Background()
	vlanCommands := []string{
		"configure terminal",
		"vlan 10",
		"  name storage",
		"  description Storage network",
		"vlan 20",
		"exit",
		"copy running-config startup-config",
	}
	portCommands := []string{
		"configure terminal",
		"interface Eth1/1",
		"  description uplink",
		"  switchport mode trunk",
		"  switchport trunk allowed vlan 10,20",
		"  switchport trunk native vlan 10",
		"  mtu 9216",
		"  no shutdown",
		"interface Eth1/2",
		"  description uplink",
		"  switchport mode trunk",
		"  switchport trunk allowed vlan 10,20",
		"  switchport trunk native vlan 10",
		"  mtu 9216",
		"  no shutdown",
		"interface Eth1/3",
		"  switchport mode access",
		"  switchport access vlan 20",
		"  no shutdown",
		"interface Eth1/4",
		"  switchport mode trunk",
		"  switchport trunk allowed vlan 20",
		"  no switchport trunk native vlan",
		"  no shutdown",
		"exit",
		"copy running-config startup-config",
	}

	manager := func(run func(Manager) error) func(*Config) error {
		return func(config *Config) error {
			m, err := newSSHManager(config, testSSHLogger())
			if err != nil {
				return err
			}
			return errors.Join(run(m), m.Close())
		}
	}
	configurator := func(run func(Configurator, *Config) error) func(*Config) error {
		return func(config *Config) error {
			c, err := newCiscoNexusConfigurator(config, testSSHLogger())
			if err != nil {
				return err
			}
			return errors.Join(run(c, config), c.Close())
		}
	}

	tests := []struct {
		name string
		run  func(*Config) error
		want []string
	}{
		{
			name: "Manager.SetPortVLAN",
			run:  manager(func(m Manager) error { return m.SetPortVLAN(ctx, "Eth1/3", 100) }),
			want: []string{"configure terminal ; interface Eth1/3 ; switchport mode access ; switchport access vlan 100 ; end"},
		},
		{
			name: "Manager.GetPortVLAN",
			run: manager(func(m Manager) error {
				vlan, err := m.GetPortVLAN(ctx, "Eth1/3")
				if err == nil && vlan != 100 {
					t.Errorf("GetPortVLAN() = %d, want 100", vlan)
				}
				return err
			}),
			want: []string{wireSwitchport},
		},
		{
			name: "Manager.GetPortStatus",
			run: manager(func(m Manager) error {
				status, err := m.GetPortStatus(ctx, "Eth1/3")
				if err == nil && (!status.LinkUp || status.AccessVLAN != 100) {
					t.Errorf("GetPortStatus() = %+v, want link up on VLAN 100", status)
				}
				return err
			}),
			want: []string{wireSwitchport, wireStatus},
		},
		{
			name: "Manager.ListPorts",
			run: manager(func(m Manager) error {
				ports, err := m.ListPorts(ctx)
				if err == nil && len(ports) != 1 {
					t.Errorf("ListPorts() gave %d ports, want 1", len(ports))
				}
				return err
			}),
			want: []string{wireList},
		},
		{
			name: "Manager.EnablePort",
			run:  manager(func(m Manager) error { return m.EnablePort(ctx, "Eth1/3") }),
			want: []string{"configure terminal ; interface Eth1/3 ; no shutdown ; end"},
		},
		{
			name: "Manager.DisablePort",
			run:  manager(func(m Manager) error { return m.DisablePort(ctx, "Eth1/3") }),
			want: []string{"configure terminal ; interface Eth1/3 ; shutdown ; end"},
		},
		{
			name: "Configurator.Configure",
			run:  configurator(func(c Configurator, config *Config) error { return c.Configure(ctx, config) }),
			want: slices.Concat(vlanCommands, portCommands),
		},
		{
			name: "Configurator.Verify",
			run:  configurator(func(c Configurator, config *Config) error { return c.Verify(ctx, config) }),
			want: []string{wireVLANs, wireInterfaces},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sw := transporttest.NewSSHSwitch(t, map[string]transporttest.Answer{
				wireSwitchport: {Stdout: "Operational Mode: static access\nAccess Mode VLAN: 100 (provisioning)\n"},
				wireStatus:     {Stdout: wireStatusTable},
				wireList:       {Stdout: wireStatusTable},
				wireVLANs:      {Stdout: "10 storage active\n20 VLAN0020 active\n"},
				wireInterfaces: {Stdout: "Eth1/1\nEth1/2\nEth1/3\nEth1/4\n"},
			})
			if err := tt.run(wireConfig(sw)); err != nil {
				t.Fatalf("operation failed: %v", err)
			}
			seen := sw.Observe()
			if !slices.Equal(seen.Commands, tt.want) {
				t.Fatalf("the switch was sent\n%q\nwant\n%q", seen.Commands, tt.want)
			}
			if seen.Connections != 1 {
				t.Fatalf("the operation made %d connections, want 1", seen.Connections)
			}
		})
	}
}

// TestFailedCommandOnTheWire gives the driver's error the switch's own words
// and stops the configurator at the command that failed.
func TestFailedCommandOnTheWire(t *testing.T) {
	sw := transporttest.NewSSHSwitch(t, map[string]transporttest.Answer{
		"vlan 10": {Stderr: "% Permission denied", Fails: true},
	})
	config := wireConfig(sw)
	c, err := newCiscoNexusConfigurator(config, testSSHLogger())
	if err != nil {
		t.Fatalf("new configurator: %v", err)
	}
	err = c.ConfigureVLANs(context.Background(), config.VLANs)
	var failed ErrCommandFailed
	if !errors.As(err, &failed) {
		t.Fatalf("ConfigureVLANs() error = %T %v, want ErrCommandFailed", err, err)
	}
	if failed.Command != "vlan 10" || failed.Output != "% Permission denied" || failed.Cause == nil {
		t.Fatalf("ErrCommandFailed = %+v, want the command, stderr and a cause", failed)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if seen := sw.Observe().Commands; !slices.Equal(seen, []string{"configure terminal", "vlan 10"}) {
		t.Fatalf("the switch was sent %q, want nothing after the failure", seen)
	}
}
