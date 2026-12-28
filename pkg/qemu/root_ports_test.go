package qemu

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wantRootPorts are the arguments of the eight root ports, written out so
// the golden command lines do not take them from the code under test.
func wantRootPorts() []string {
	var args []string
	for i := 1; i <= 8; i++ {
		args = append(args, "-device", fmt.Sprintf("pcie-root-port,id=rp%d,bus=pcie.0,chassis=%d,slot=%d", i, i, i))
	}
	return args
}

// containsRun reports the index of want as a contiguous run in args, or -1.
func containsRun(args, want []string) int {
	for i := 0; i+len(want) <= len(args); i++ {
		if slices.Equal(args[i:i+len(want)], want) {
			return i
		}
	}
	return -1
}

func TestBuildQEMUCommand_RootPortsOnEachArch(t *testing.T) {
	f := newArchFixture(t)
	for name, cfg := range map[string]*Config{"x86_64": f.x86Config(), "aarch64": f.aarch64Config()} {
		t.Run(name, func(t *testing.T) {
			args := buildArgs(t, cfg, BootModeBoot)
			ports := containsRun(args, wantRootPorts())
			require.GreaterOrEqual(t, ports, 0, "eight root ports in %v", args)
			// The ports come after every other device of the root bus, whose
			// automatic PCI addresses the guest knows its hardware by.
			rng := slices.Index(args, "virtio-rng-pci,rng=rng0")
			assert.Less(t, rng, ports)
		})
	}
}

func TestBuildQEMUCommand_SeveralInterfaces(t *testing.T) {
	f := newArchFixture(t)
	two := []NetworkInterface{
		{ID: "a", TapDevice: "tap-a", MACAddress: "52:54:00:00:00:0a", RootPort: "rp1"},
		{ID: "b", TapDevice: "tap-b", RootPort: "rp3"},
	}

	for name, cfg := range map[string]*Config{"x86_64": f.x86Config(), "aarch64": f.aarch64Config()} {
		t.Run(name, func(t *testing.T) {
			cfg.Interfaces = two
			args := buildArgs(t, cfg, BootModeBoot)

			first := containsRun(args, []string{"-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0"})
			require.GreaterOrEqual(t, first, 0, "the management interface stays on the root bus")
			ports := containsRun(args, wantRootPorts())
			require.GreaterOrEqual(t, ports, 0)
			more := containsRun(args, []string{
				"-netdev", "tap,id=net-a,ifname=tap-a,script=no,downscript=no,vnet_hdr=on",
				"-device", "virtio-net-pci,id=nic-a,netdev=net-a,bus=rp1,mac=52:54:00:00:00:0a,csum=off,guest_csum=off",
				"-netdev", "tap,id=net-b,ifname=tap-b,script=no,downscript=no,vnet_hdr=on",
				"-device", "virtio-net-pci,id=nic-b,netdev=net-b,bus=rp3,csum=off,guest_csum=off",
			})
			assert.Greater(t, more, ports, "a device follows the port it names")
		})
	}

	refused := map[string][]NetworkInterface{
		"no id":                {{TapDevice: "tap-a", RootPort: "rp1"}},
		"option in the id":     {{ID: "a,x=y", TapDevice: "tap-a", RootPort: "rp1"}},
		"no TAP device":        {{ID: "a", RootPort: "rp1"}},
		"option in the TAP":    {{ID: "a", TapDevice: "t,script=x", RootPort: "rp1"}},
		"TAP name too long":    {{ID: "a", TapDevice: "tap-0123456789ab", RootPort: "rp1"}},
		"not a MAC address":    {{ID: "a", TapDevice: "tap-a", MACAddress: "x", RootPort: "rp1"}},
		"no root port":         {{ID: "a", TapDevice: "tap-a"}},
		"unknown root port":    {{ID: "a", TapDevice: "tap-a", RootPort: "rp9"}},
		"one root port twice":  {{ID: "a", TapDevice: "tap-a", RootPort: "rp1"}, {ID: "b", TapDevice: "tap-b", RootPort: "rp1"}},
		"one id twice":         {{ID: "a", TapDevice: "tap-a", RootPort: "rp1"}, {ID: "a", TapDevice: "tap-b", RootPort: "rp2"}},
		"one TAP device twice": {{ID: "a", TapDevice: "tap-a", RootPort: "rp1"}, {ID: "b", TapDevice: "tap-a", RootPort: "rp2"}},
	}
	for name, nics := range refused {
		t.Run(name, func(t *testing.T) {
			cfg := f.x86Config()
			cfg.Interfaces = nics
			assert.ErrorIs(t, cfg.Validate(), ErrInvalidConfiguration)
		})
	}

	t.Run("nine interfaces", func(t *testing.T) {
		cfg := f.x86Config()
		for i := 1; i <= 9; i++ {
			cfg.Interfaces = append(cfg.Interfaces, NetworkInterface{
				ID: fmt.Sprint(i), TapDevice: fmt.Sprintf("tap%d", i), RootPort: fmt.Sprintf("rp%d", i),
			})
		}
		var full ErrNoRootPort
		require.ErrorAs(t, cfg.Validate(), &full)
		assert.Equal(t, 8, full.Ports)
		cfg.Interfaces = cfg.Interfaces[:8]
		assert.NoError(t, cfg.Validate())
	})
}

func TestFreeRootPort(t *testing.T) {
	port, err := FreeRootPort(nil)
	require.NoError(t, err)
	assert.Equal(t, "rp1", port)

	port, err = FreeRootPort([]string{"rp1", "rp3"})
	require.NoError(t, err)
	assert.Equal(t, "rp2", port)

	_, err = FreeRootPort([]string{"rp1", "rp2", "rp3", "rp4", "rp5", "rp6", "rp7", "rp8"})
	var full ErrNoRootPort
	require.ErrorAs(t, err, &full)
	assert.Equal(t, 8, full.Ports)
	assert.Contains(t, err.Error(), "8")
}
