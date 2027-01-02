package qemu

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
)

func TestVM964_NetworkArgs(t *testing.T) {
	tests := []struct {
		name   string
		config *Config
		want   []string
	}{
		{"none", &Config{NetworkMode: "none"}, nil},
		{"tap", &Config{NetworkMode: "user", TapDevice: "tap0"}, []string{
			"-netdev", "tap,id=net0,ifname=tap0,script=no,downscript=no,vnet_hdr=on",
			"-device", "virtio-net-pci,netdev=net0,csum=off,guest_csum=off",
		}},
		{"tap with mac", &Config{TapDevice: "tap1", MACAddress: "52:54:00:00:00:01"}, []string{
			"-netdev", "tap,id=net0,ifname=tap1,script=no,downscript=no,vnet_hdr=on",
			"-device", "virtio-net-pci,netdev=net0,mac=52:54:00:00:00:01,csum=off,guest_csum=off",
		}},
		{"user with port forwards", &Config{NetworkMode: "user", PortForwards: []PortForward{
			{HostPort: 2222, GuestPort: 22},
			{HostPort: 5353, GuestPort: 53, Protocol: "udp"},
		}}, []string{
			"-netdev", "user,id=net0,hostfwd=tcp::2222-:22,hostfwd=udp::5353-:53",
			"-device", "virtio-net-pci,netdev=net0",
		}},
		{"missing bridge falls back to user", &Config{NetworkMode: "bridge", BridgeName: "nobr964x"}, []string{
			"-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
		}},
		{"a mode that is no name gets no option", &Config{NetworkMode: "socket"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vm := &VM{config: tt.config, logger: logging.DefaultLogger()}
			assert.Equal(t, tt.want, vm.networkArgs())
		})
	}
}

func TestVM964_NetworkArgsOVSWithoutTAPFallsBack(t *testing.T) {
	vm := &VM{logger: logging.DefaultLogger(), config: &Config{
		NetworkMode: "user",
		OVS:         &OVSConfig{Enable: true},
	}}
	assert.Equal(t, []string{"-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0"}, vm.networkArgs())
}
