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

package entities

import (
	"fmt"
	"strings"
)

// DeviceClass names the MCU board family a device profile enrolls as
// (SPEC row device-enrollment). The empty class means the profile is
// not an MCU device.
type DeviceClass string

const (
	// DeviceClassAVR is the AVR board family (ATmega/AVR-Dx with DICE).
	DeviceClassAVR DeviceClass = "avr"
	// DeviceClassRP2350 is the Raspberry Pi RP2350.
	DeviceClassRP2350 DeviceClass = "rp2350"
	// DeviceClassESP32C6 is the Espressif ESP32-C6.
	DeviceClassESP32C6 DeviceClass = "esp32-c6"
	// DeviceClassNRF54L15 is the Nordic nRF54L15.
	DeviceClassNRF54L15 DeviceClass = "nrf54l15"
	// DeviceClassSTM32H5 is the ST STM32H5.
	DeviceClassSTM32H5 DeviceClass = "stm32h5"
)

// ValidDeviceClasses returns every device class a profile accepts.
func ValidDeviceClasses() []DeviceClass {
	return []DeviceClass{
		DeviceClassAVR,
		DeviceClassRP2350,
		DeviceClassESP32C6,
		DeviceClassNRF54L15,
		DeviceClassSTM32H5,
	}
}

// ErrInvalidDeviceClass reports a DeviceProfile.DeviceClass outside
// ValidDeviceClasses.
type ErrInvalidDeviceClass struct {
	Value string
}

func (e ErrInvalidDeviceClass) Error() string {
	names := make([]string, 0, len(ValidDeviceClasses()))
	for _, c := range ValidDeviceClasses() {
		names = append(names, string(c))
	}
	return fmt.Sprintf("invalid device class %q (want one of %s, or empty)", e.Value, strings.Join(names, ", "))
}

// ValidateDeviceClass checks DeviceClass: empty, or one of
// ValidDeviceClasses (exact, lower case).
func (p *DeviceProfile) ValidateDeviceClass() error {
	if p.DeviceClass == "" {
		return nil
	}
	for _, c := range ValidDeviceClasses() {
		if p.DeviceClass == c {
			return nil
		}
	}
	return ErrInvalidDeviceClass{Value: string(p.DeviceClass)}
}
