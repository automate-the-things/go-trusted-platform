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
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestDeviceProfile_ValidateDeviceClass(t *testing.T) {
	for _, c := range ValidDeviceClasses() {
		p := &DeviceProfile{DeviceClass: c}
		assert.NoError(t, p.ValidateDeviceClass(), "class %q", c)
	}

	// Empty means the profile is not an MCU device.
	assert.NoError(t, (&DeviceProfile{}).ValidateDeviceClass())

	for _, bad := range []DeviceClass{"esp32", "RP2350", "nrf54", " avr", "stm32h7"} {
		err := (&DeviceProfile{DeviceClass: bad}).ValidateDeviceClass()
		var dc ErrInvalidDeviceClass
		require.True(t, errors.As(err, &dc), "class %q: %v", bad, err)
		assert.Equal(t, string(bad), dc.Value)
		assert.Contains(t, err.Error(), "rp2350")
	}
}

func TestValidDeviceClasses_NamesTheRowBoards(t *testing.T) {
	assert.ElementsMatch(t, []DeviceClass{
		DeviceClassAVR, DeviceClassRP2350, DeviceClassESP32C6,
		DeviceClassNRF54L15, DeviceClassSTM32H5,
	}, ValidDeviceClasses())
	assert.Equal(t, DeviceClass("esp32-c6"), DeviceClassESP32C6)
}

func TestDeviceProfile_DeviceClassSerialization(t *testing.T) {
	p := DeviceProfile{DeviceClass: DeviceClassNRF54L15}

	y, err := yaml.Marshal(p)
	require.NoError(t, err)
	assert.Contains(t, string(y), "device-class: nrf54l15")
	var py DeviceProfile
	require.NoError(t, yaml.Unmarshal(y, &py))
	assert.Equal(t, DeviceClassNRF54L15, py.DeviceClass)

	j, err := json.Marshal(p)
	require.NoError(t, err)
	assert.Contains(t, string(j), `"device_class":"nrf54l15"`)
	var pj DeviceProfile
	require.NoError(t, json.Unmarshal(j, &pj))
	assert.Equal(t, DeviceClassNRF54L15, pj.DeviceClass)

	empty, err := json.Marshal(DeviceProfile{})
	require.NoError(t, err)
	assert.NotContains(t, string(empty), "device_class")
}
