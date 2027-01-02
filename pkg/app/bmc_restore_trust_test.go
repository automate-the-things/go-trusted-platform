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

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// A factory restore moves the BMC's SPKI pin to the certificate the BMC
// regenerated (read over the connection pinned to the old one), so the
// next connection does not fall back to trust on first use.
func TestRunRestoreCore_PinsRestoredCertificate(t *testing.T) {
	core, dev := minimalRestoreCore(t)
	cert := testIssuedCertificate()
	core.restorer = &inlineRestorer{cert: cert}

	deleted := false
	core.pinDeleter = func(context.Context, string, int) error {
		deleted = true
		return nil
	}
	type pinCall struct {
		host       string
		port       int
		spki, cert string
	}
	var got []pinCall
	core.pinUpdater = func(_ context.Context, host string, port int, spki, certFP string) error {
		got = append(got, pinCall{host, port, spki, certFP})
		return nil
	}

	result, err := runRestoreCore(context.Background(), 42, "bmc.internal", "bmc.internal:443", "", core)
	if err != nil {
		t.Fatalf("runRestoreCore: %v", err)
	}
	want := pinCall{"bmc.internal", 443, certSPKISHA256(cert), bmc.CertDERSHA256Hex(cert)}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("pinUpdater calls = %+v, want [%+v]", got, want)
	}
	if deleted {
		t.Error("pinDeleter called although the restored certificate was pinned")
	}
	findRestoreStep(t, result, "pin-update", true)
	if dev.BMCEnrollment == nil || dev.BMCEnrollment.PinSPKISHA256 != want.spki {
		t.Errorf("device pin = %+v, want SPKI %s", dev.BMCEnrollment, want.spki)
	}
}

// A failed pin move is reported on its step and the device record keeps
// no pin it does not hold.
func TestRunRestoreCore_PinUpdateFailureReported(t *testing.T) {
	core, dev := minimalRestoreCore(t)
	core.restorer = &inlineRestorer{cert: testIssuedCertificate()}
	core.pinUpdater = func(context.Context, string, int, string, string) error {
		return errors.New("pin store down")
	}

	result, err := runRestoreCore(context.Background(), 42, "bmc.internal", "bmc.internal:443", "", core)
	if err != nil {
		t.Fatalf("runRestoreCore: %v", err)
	}
	findRestoreStep(t, result, "pin-update", false)
	if dev.BMCEnrollment.PinSPKISHA256 != "" {
		t.Errorf("device pin = %q after a failed pin update, want empty", dev.BMCEnrollment.PinSPKISHA256)
	}
}

// The REST and gRPC restore routes carry a device profile ID, not a device
// ID: the device whose enrollment a restore clears is the one enrolled at
// the profile's BMC host.
func TestRestoreDeviceForHost(t *testing.T) {
	other := &entities.Device{ID: 7, BMCEnrollment: &entities.BMCEnrollment{Host: "192.0.2.9"}}
	target := &entities.Device{ID: 11, BMCEnrollment: &entities.BMCEnrollment{Host: "192.0.2.5"}}
	list := func(context.Context) ([]*entities.Device, error) {
		return []*entities.Device{nil, {ID: 3}, other, target}, nil
	}

	load := restoreDeviceForHost(bmcControllers{devices: list}, "192.0.2.5", 443)
	dev, err := load(context.Background(), 3) // 3 is the profile ID; device 3 is not the BMC's
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if dev != target {
		t.Fatalf("device = %+v, want device 11", dev)
	}

	_, err = restoreDeviceForHost(bmcControllers{devices: list}, "192.0.2.6", 443)(context.Background(), 3)
	var none ErrBMCRestoreNoEnrolledDevice
	if !errors.As(err, &none) || none.Host != "192.0.2.6" {
		t.Fatalf("err = %v, want ErrBMCRestoreNoEnrolledDevice for 192.0.2.6", err)
	}

	listErr := errors.New("device store down")
	_, err = restoreDeviceForHost(bmcControllers{devices: func(context.Context) ([]*entities.Device, error) {
		return nil, listErr
	}}, "192.0.2.5", 443)(context.Background(), 3)
	if !errors.Is(err, listErr) {
		t.Fatalf("err = %v, want the list error", err)
	}
}
