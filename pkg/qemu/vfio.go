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
	"fmt"
	"regexp"
	"strings"
)

// VFIODevice is a host PCI device passed through to the guest with
// vfio-pci. The host must have bound the device to the vfio-pci driver
// before the VM starts; QEMU opens /dev/vfio/<group> for it.
type VFIODevice struct {
	// Address is the device's PCI address in domain:bus:slot.function
	// form, for example 0000:01:00.0. A bus:slot.function address is
	// taken as domain 0000.
	Address string `yaml:"address" json:"address" mapstructure:"address"`

	// ID is the QEMU device id. Empty means vfio<n>, n being the device's
	// position in Config.VFIODevices.
	ID string `yaml:"id,omitempty" json:"id,omitempty" mapstructure:"id"`
}

// pciAddressPattern matches a full PCI address, domain included.
var pciAddressPattern = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-1][0-9a-f]\.[0-7]$`)

// NormalizePCIAddress returns the canonical domain:bus:slot.function form
// of a PCI address (lower case, domain 0000 when omitted), or an error
// wrapping ErrInvalidConfiguration when the address is malformed.
func NormalizePCIAddress(address string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(address))
	if strings.Count(a, ":") == 1 {
		a = "0000:" + a
	}
	if !pciAddressPattern.MatchString(a) {
		return "", &SentinelCauseError{Sentinel: ErrInvalidConfiguration, Cause: &MessageError{Msg: "invalid PCI address " + address}}
	}
	return a, nil
}

// vfioIDPattern is QEMU's identifier syntax (id_wellformed): a letter, then
// letters, digits, '-', '.' or '_'. An id outside it is refused: QEMU's
// option parser would split a ',' or '=' in it into further properties.
var vfioIDPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)

// validateVFIODevices checks every device address and id and refuses a
// device listed twice: a host device can be assigned to a guest only once.
func validateVFIODevices(devices []VFIODevice) error {
	seen := make(map[string]bool, len(devices))
	ids := make(map[string]bool, len(devices))
	for i, d := range devices {
		a, err := NormalizePCIAddress(d.Address)
		if err != nil {
			return err
		}
		if seen[a] {
			return &SentinelCauseError{Sentinel: ErrInvalidConfiguration, Cause: &MessageError{Msg: "PCI device " + a + " is assigned twice"}}
		}
		seen[a] = true
		id := vfioDeviceID(d, i)
		if !vfioIDPattern.MatchString(id) {
			return &SentinelCauseError{Sentinel: ErrInvalidConfiguration, Cause: &MessageError{Msg: fmt.Sprintf("VFIO device id %q is not a QEMU identifier", id)}}
		}
		if ids[id] {
			return &SentinelCauseError{Sentinel: ErrInvalidConfiguration, Cause: &MessageError{Msg: "VFIO device id " + id + " is used twice"}}
		}
		ids[id] = true
	}
	return nil
}

func vfioDeviceID(d VFIODevice, i int) string {
	if d.ID != "" {
		return d.ID
	}
	return fmt.Sprintf("vfio%d", i)
}

// vfioArgs returns the -device arguments that pass the configured host
// devices through to the guest. Only the configured devices appear: a
// host device not listed is never visible to the guest.
func vfioArgs(devices []VFIODevice) ([]string, error) {
	if err := validateVFIODevices(devices); err != nil {
		return nil, err
	}
	args := make([]string, 0, 2*len(devices))
	for i, d := range devices {
		a, _ := NormalizePCIAddress(d.Address)
		args = append(args, "-device", fmt.Sprintf("vfio-pci,host=%s,id=%s", a, vfioDeviceID(d, i)))
	}
	return args, nil
}
