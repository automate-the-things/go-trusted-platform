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

package app

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// The REST and gRPC enroll routes carry a BMC profile ID, not a device ID.
// The device an enrollment is stamped on is the one the caller names, or
// with none the device already enrolled at the profile's BMC host; the
// profile ID never selects a device.
func TestResolveEnrollDevice(t *testing.T) {
	enrolled := &entities.Device{ID: 11, BMCEnrollment: &entities.BMCEnrollment{Host: "192.0.2.5"}}
	named := &entities.Device{ID: 20}
	profileTwin := &entities.Device{ID: 3} // shares the profile's ID; not the BMC's device
	byID := map[uint64]*entities.Device{3: profileTwin, 11: enrolled, 20: named}

	var loaded []uint64
	load := func(_ context.Context, id uint64) (*entities.Device, error) {
		loaded = append(loaded, id)
		if d, ok := byID[id]; ok {
			return d, nil
		}
		return nil, errors.New("device not found")
	}
	list := func(context.Context) ([]*entities.Device, error) {
		return []*entities.Device{nil, profileTwin, enrolled, named}, nil
	}
	ctx := context.Background()

	t.Run("named device", func(t *testing.T) {
		loaded = nil
		dev, err := resolveEnrollDevice(ctx, load, bmcControllers{devices: list}, 20, "192.0.2.5", 443)
		if err != nil || dev != named {
			t.Fatalf("dev, err = %+v, %v; want device 20", dev, err)
		}
		if len(loaded) != 1 || loaded[0] != 20 {
			t.Fatalf("loaded = %v, want [20]", loaded)
		}
	})

	t.Run("named device missing", func(t *testing.T) {
		_, err := resolveEnrollDevice(ctx, load, bmcControllers{devices: list}, 99, "192.0.2.5", 443)
		var loadErr ErrBMCEnrollDeviceLoad
		if !errors.As(err, &loadErr) || loadErr.DeviceID != 99 {
			t.Fatalf("err = %v, want ErrBMCEnrollDeviceLoad for 99", err)
		}
	})

	t.Run("re-enrolls the device enrolled at the host", func(t *testing.T) {
		loaded = nil
		dev, err := resolveEnrollDevice(ctx, load, bmcControllers{devices: list}, 0, "192.0.2.5", 443)
		if err != nil || dev != enrolled {
			t.Fatalf("dev, err = %+v, %v; want device 11", dev, err)
		}
		if len(loaded) != 0 {
			t.Fatalf("loaded = %v, want no load by ID", loaded)
		}
	})

	t.Run("no device named or enrolled", func(t *testing.T) {
		_, err := resolveEnrollDevice(ctx, load, bmcControllers{devices: list}, 0, "192.0.2.6", 443)
		var none ErrBMCEnrollNoDevice
		if !errors.As(err, &none) || none.Host != "192.0.2.6" {
			t.Fatalf("err = %v, want ErrBMCEnrollNoDevice for 192.0.2.6", err)
		}
	})

	t.Run("list error", func(t *testing.T) {
		listErr := errors.New("device store down")
		_, err := resolveEnrollDevice(ctx, load, bmcControllers{devices: func(context.Context) ([]*entities.Device, error) {
			return nil, listErr
		}}, 0, "192.0.2.5", 443)
		if !errors.Is(err, listErr) {
			t.Fatalf("err = %v, want the list error", err)
		}
	})
}
