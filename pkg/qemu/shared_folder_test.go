// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package qemu

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sharedFolderArgs is every way QEMU has to show a guest a folder of its
// host, spelled out here so that dropping one from the check fails a test.
var sharedFolderArgs = map[string][]string{
	"virtfs":                    {"-virtfs", "local,path=/srv,mount_tag=t,security_model=none"},
	"virtfs with two dashes":    {"--virtfs", "local,path=/srv,mount_tag=t,security_model=none"},
	"synthetic virtfs":          {"-virtfs_synth"},
	"fsdev":                     {"-fsdev", "local,id=f0,path=/srv,security_model=none"},
	"9p over PCI":               {"-device", "virtio-9p-pci,fsdev=f0,mount_tag=t"},
	"9p over MMIO":              {"-device", "virtio-9p-device,fsdev=f0,mount_tag=t"},
	"9p over CCW":               {"-device", "virtio-9p-ccw,fsdev=f0,mount_tag=t"},
	"virtio-fs over PCI":        {"-device", "vhost-user-fs-pci,chardev=c0,tag=t"},
	"virtio-fs over MMIO":       {"-device", "vhost-user-fs-device,chardev=c0,tag=t"},
	"virtio-fs in JSON":         {"-device", `{"driver":"vhost-user-fs-pci","chardev":"c0","tag":"t"}`},
	"virtio-fs as a later key":  {"-device", "virtio-net-pci,mac=52:54:00:00:00:01,driver=vhost-user-fs-pci"},
	"a vhost-user device by id": {"-device", "vhost-user-device-pci,virtio-id=26,chardev=c0"},
	"the same as a test device": {"-device", "vhost-user-test-device-pci,virtio-id=26,chardev=c0"},
	"a media device over USB":   {"-device", "usb-mtp,rootdir=/srv"},
	"a folder as a FAT disk":    {"-drive", "format=raw,file=fat:rw:/srv"},
	"the same as a hard disk":   {"-hda", "fat:/srv"},
	"the same in a filter":      {"-drive", "file=blkdebug::fat:/srv"},
	"the same by its driver":    {"-drive", "driver=vvfat,dir=/srv"},
	"the same as a block node":  {"-blockdev", `{"driver":"vvfat","node-name":"n0","dir":"/srv"}`},
	"SMB in user networking":    {"-netdev", "user,id=net0,smb=/srv"},
	"SMB in JSON":               {"-netdev", `{"type":"user","id":"net0","smb":"/srv"}`},
	"TFTP in user networking":   {"-nic", "user,tftp=/srv"},
}

func TestBuildQEMUCommand_EachSharedFolderDeviceRefused(t *testing.T) {
	for name, args := range sharedFolderArgs {
		t.Run(name, func(t *testing.T) {
			whole := append([]string{"-machine", "q35", "-m", "1024"}, args...)
			require.ErrorIs(t, refuseSharedFolders(whole), ErrSharedFolderRefused)
		})
	}

	// The builder runs the check on what it made: a value that carries a
	// device past the validation is refused there too.
	t.Run("the finished command is checked", func(t *testing.T) {
		cfg := newArchFixture(t).x86Config()
		cfg.SerialLogFile = "/tmp/serial.log,driver=vvfat"
		_, err := unvalidatedVM(cfg).buildQEMUCommand(context.Background(), BootModeBoot)
		require.ErrorIs(t, err, ErrSharedFolderRefused)
	})

	t.Run("a directory is not a disk", func(t *testing.T) {
		f := newArchFixture(t)
		cfg := f.x86Config()
		cfg.DiskPath = f.dir
		_, err := NewVM(cfg, nil)
		require.ErrorIs(t, err, ErrSharedFolderRefused)

		cfg = f.x86Config()
		cfg.ISO = f.dir
		_, err = NewVM(cfg, nil)
		require.ErrorIs(t, err, ErrSharedFolderRefused)
	})
}

func TestBuildQEMUCommand_NoGuestHasASharedFolder(t *testing.T) {
	arches := map[string]func(archFixture) *Config{
		"x86_64":  archFixture.x86Config,
		"aarch64": archFixture.aarch64Config,
	}
	networks := map[string]func(*Config){
		NetworkModeNone:   func(c *Config) {},
		NetworkModeUser:   func(c *Config) { c.PortForwards = []PortForward{{HostPort: 2222, GuestPort: 22}} },
		NetworkModeBridge: func(c *Config) { c.BridgeName = "nobr4258x" },
		NetworkModeTap:    func(c *Config) { c.TapDevice = "tap0"; c.MACAddress = "52:54:00:00:00:01" },
	}
	for arch, newConfig := range arches {
		for _, boot := range []BootMode{BootModeInstall, BootModeBoot, BootModePXE} {
			for mode, set := range networks {
				t.Run(arch+"/"+string(boot)+"/"+mode, func(t *testing.T) {
					f := newArchFixture(t)
					cfg := newConfig(f)
					cfg.ISO = f.path("iso.iso")
					cfg.NetworkMode = mode
					set(cfg)
					if arch == "aarch64" && boot == BootModeInstall {
						// There is no such guest: the architecture has no install ISO.
						_, err := unvalidatedVM(cfg).buildQEMUCommand(context.Background(), boot)
						require.ErrorContains(t, err, "no install ISO")
						return
					}
					args := buildArgs(t, cfg, boot)
					require.NotEmpty(t, args)
					assert.NoError(t, refuseSharedFolders(args))
				})
			}
		}
	}
}

func TestNetworkMode_UnknownRefused(t *testing.T) {
	for _, mode := range []string{"socket", "USER", "user,smb=/srv", "user,id=net1", "tap,ifname=x", " none"} {
		t.Run(mode, func(t *testing.T) {
			cfg := newArchFixture(t).x86Config()
			cfg.NetworkMode = mode
			_, err := NewVM(cfg, nil)
			require.ErrorIs(t, err, ErrInvalidConfiguration)

			// A TAP device does not hide the mode, and the builder asks again.
			cfg.TapDevice = "tap0"
			_, err = unvalidatedVM(cfg).buildQEMUCommand(context.Background(), BootModeBoot)
			require.ErrorIs(t, err, ErrInvalidConfiguration)
		})
	}
	for _, mac := range []string{"nonsense", "52:54:00:00:00:01,driver=x", "02:00:5e:10:00:00:00:01"} {
		t.Run("mac "+mac, func(t *testing.T) {
			require.ErrorIs(t, ValidateNetwork(NetworkModeUser, "", mac), ErrInvalidConfiguration)
		})
	}
}

func TestNetworkMode_TapNeedsItsDevice(t *testing.T) {
	require.ErrorIs(t, ValidateNetwork(NetworkModeTap, "", ""), ErrInvalidConfiguration)
	require.ErrorIs(t, ValidateNetwork(NetworkModeTap, "tap0,script=/x", ""), ErrInvalidConfiguration)
	require.NoError(t, ValidateNetwork(NetworkModeTap, "tap0", ""))

	cfg := newArchFixture(t).x86Config()
	cfg.NetworkMode = NetworkModeTap
	_, err := NewVM(cfg, nil)
	require.ErrorIs(t, err, ErrInvalidConfiguration)
}

func TestMonitor_AddsOnlyListedDevices(t *testing.T) {
	m, srv := connectFakeMonitor(t, nil)
	before := len(srv.commands())

	for _, driver := range []string{"vhost-user-fs-pci", "virtio-9p-pci", "usb-mtp"} {
		require.ErrorIs(t, m.deviceAdd(map[string]interface{}{"driver": driver, "id": "d0"}), ErrSharedFolderRefused, driver)
	}
	for _, args := range []map[string]interface{}{
		{"driver": "e1000", "id": "d0"},
		{"driver": 7, "id": "d0"},
		{"id": "d0"},
	} {
		require.ErrorIs(t, m.deviceAdd(args), ErrInvalidConfiguration)
	}
	assert.Len(t, srv.commands(), before, "a refused device never reaches QEMU")

	for _, driver := range []string{"virtio-blk-pci", "virtio-net-pci"} {
		require.NoError(t, m.deviceAdd(map[string]interface{}{"driver": driver, "id": "d0"}), driver)
	}
	assert.Len(t, srv.commands(), before+2)
}
