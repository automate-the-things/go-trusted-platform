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
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizePCIAddress(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{in: "0000:01:00.0", want: "0000:01:00.0"},
		{in: "01:00.0", want: "0000:01:00.0"},
		{in: "0000:3B:00.1", want: "0000:3b:00.1"},
		{in: " 0001:af:1f.7 ", want: "0001:af:1f.7"},
	} {
		got, err := NormalizePCIAddress(tc.in)
		require.NoError(t, err, tc.in)
		assert.Equal(t, tc.want, got, tc.in)
	}
	for _, bad := range []string{"", "01:00", "0000:01:00.8", "zz:00.0", "0000:01:20.0", "/dev/vfio/1"} {
		_, err := NormalizePCIAddress(bad)
		assert.ErrorIs(t, err, ErrInvalidConfiguration, bad)
	}
}

func TestBuildQEMUCommand_VFIODevicesPassedThrough(t *testing.T) {
	f := newArchFixture(t)
	cfg := f.x86Config()
	cfg.VFIODevices = []VFIODevice{{Address: "01:00.0"}, {Address: "0000:02:00.0", ID: "gpu1"}}
	vm, err := NewVM(cfg, nil)
	require.NoError(t, err)

	cmd, err := vm.buildQEMUCommand(context.Background(), BootModeBoot)
	require.NoError(t, err)

	assert.True(t, hasArgPair(cmd.Args, "-device", "vfio-pci,host=0000:01:00.0,id=vfio0"), cmd.Args)
	assert.True(t, hasArgPair(cmd.Args, "-device", "vfio-pci,host=0000:02:00.0,id=gpu1"), cmd.Args)
}

func TestBuildQEMUCommand_NoVFIODeviceUnlessAssigned(t *testing.T) {
	f := newArchFixture(t)
	vm, err := NewVM(f.x86Config(), nil)
	require.NoError(t, err)

	cmd, err := vm.buildQEMUCommand(context.Background(), BootModeBoot)
	require.NoError(t, err)

	for _, a := range cmd.Args {
		assert.NotContains(t, a, "vfio-pci", "a guest with no assigned device sees none")
	}
}

func TestValidate_RefusesBadOrDuplicateVFIODevices(t *testing.T) {
	f := newArchFixture(t)
	for name, devs := range map[string][]VFIODevice{
		"malformed":        {{Address: "not-a-device"}},
		"twice":            {{Address: "01:00.0"}, {Address: "0000:01:00.0"}},
		"duplicate id":     {{Address: "01:00.0", ID: "g"}, {Address: "02:00.0", ID: "g"}},
		"id with comma":    {{Address: "01:00.0", ID: "g,x-no-mmap=on"}},
		"id with equals":   {{Address: "01:00.0", ID: "g=1"}},
		"id with space":    {{Address: "01:00.0", ID: "g 1"}},
		"id leading digit": {{Address: "01:00.0", ID: "1g"}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := f.x86Config()
			cfg.VFIODevices = devs
			_, err := NewVM(cfg, nil)
			assert.ErrorIs(t, err, ErrInvalidConfiguration)

			_, err = unvalidatedVM(cfg).buildQEMUCommand(context.Background(), BootModeBoot)
			assert.ErrorIs(t, err, ErrInvalidConfiguration, "the builder checks it again")
		})
	}
}

func hasArgPair(args []string, flag, value string) bool {
	for i := range args {
		if args[i] == flag && i+1 < len(args) && args[i+1] == value {
			return true
		}
	}
	return slices.Contains(args, flag+"="+value)
}
