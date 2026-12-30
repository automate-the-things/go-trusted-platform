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

package main

import (
	"context"
	"log/slog"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// BMCBinding exposes a device profile's baseboard management controller to
// the Wails frontend: the power actions and the power state, the same
// BMCService operations the web console's BMC page calls (row #2039).
type BMCBinding struct {
	logger *slog.Logger
	conn   *ConnectionBinding
}

// NewBMCBinding creates a new BMCBinding.
func NewBMCBinding(logger *slog.Logger, conn *ConnectionBinding) *BMCBinding {
	return &BMCBinding{logger: logger, conn: conn}
}

// getClient returns the current platform client or an error.
func (b *BMCBinding) getClient() (platform.Client, error) {
	cl, err := b.conn.loadClient()
	if err != nil {
		return nil, err
	}
	return *cl, nil
}

// bmcPowerCall is one of BMCService's power actions.
type bmcPowerCall func(platformv1.BMCServiceClient, context.Context, *platformv1.BMCPowerRequest, ...grpc.CallOption) (*platformv1.BMCPowerResponse, error)

// power runs one power action on the profile's BMC and returns the previous
// and current power states.
func (b *BMCBinding) power(profileID uint64, call bmcPowerCall) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := call(cl.BMC(), b.conn.ctx, &platformv1.BMCPowerRequest{ProfileId: profileID})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// PowerOn powers the profile's host on.
func (b *BMCBinding) PowerOn(profileID uint64) (map[string]interface{}, error) {
	return b.power(profileID, platformv1.BMCServiceClient.PowerOn)
}

// PowerOff powers the profile's host off.
func (b *BMCBinding) PowerOff(profileID uint64) (map[string]interface{}, error) {
	return b.power(profileID, platformv1.BMCServiceClient.PowerOff)
}

// PowerReset hard-resets the profile's host.
func (b *BMCBinding) PowerReset(profileID uint64) (map[string]interface{}, error) {
	return b.power(profileID, platformv1.BMCServiceClient.PowerReset)
}

// PowerCycle powers the profile's host off and on again.
func (b *BMCBinding) PowerCycle(profileID uint64) (map[string]interface{}, error) {
	return b.power(profileID, platformv1.BMCServiceClient.PowerCycle)
}

// PowerStatus returns the power state of the profile's host.
func (b *BMCBinding) PowerStatus(profileID uint64) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().PowerStatus(b.conn.ctx, &platformv1.BMCPowerStatusRequest{ProfileId: profileID})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// SetBootDevice sets the next boot device of a device profile's BMC.
// device is the enum name, e.g. "BMC_BOOT_DEVICE_PXE"; an unknown or
// unspecified device is refused with InvalidArgument before any call.
func (b *BMCBinding) SetBootDevice(profileID uint64, device string, persistent bool) (map[string]interface{}, error) {
	value, ok := platformv1.BMCBootDevice_value[device]
	if !ok || value == int32(platformv1.BMCBootDevice_BMC_BOOT_DEVICE_UNSPECIFIED) {
		return nil, status.Errorf(codes.InvalidArgument, "unknown boot device %q", device)
	}
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().SetBootDevice(b.conn.ctx, &platformv1.BMCSetBootDeviceRequest{
		ProfileId:  profileID,
		Device:     platformv1.BMCBootDevice(value),
		Persistent: persistent,
	})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// GetBootDevice reads the current boot device of a device profile's BMC.
func (b *BMCBinding) GetBootDevice(profileID uint64) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().GetBootDevice(b.conn.ctx, &platformv1.BMCGetBootDeviceRequest{ProfileId: profileID})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// MountISO mounts the ISO image at isoURL as virtual media on a device
// profile's BMC. An empty URL is refused with InvalidArgument before any call.
func (b *BMCBinding) MountISO(profileID uint64, isoURL string) (map[string]interface{}, error) {
	isoURL = strings.TrimSpace(isoURL)
	if isoURL == "" {
		return nil, status.Error(codes.InvalidArgument, "an ISO URL is required")
	}
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().MountISO(b.conn.ctx, &platformv1.BMCMountISORequest{ProfileId: profileID, IsoUrl: isoURL})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// UnmountISO ejects the virtual media of a device profile's BMC.
func (b *BMCBinding) UnmountISO(profileID uint64) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().UnmountISO(b.conn.ctx, &platformv1.BMCUnmountISORequest{ProfileId: profileID})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// VirtualMediaStatus reads whether an image is mounted on a device profile's
// BMC, its URL and its media type.
func (b *BMCBinding) VirtualMediaStatus(profileID uint64) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().VirtualMediaStatus(b.conn.ctx, &platformv1.BMCVirtualMediaStatusRequest{ProfileId: profileID})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// GetSensors reads the sensor readings (name, value, units and status) of a
// device profile's BMC.
func (b *BMCBinding) GetSensors(profileID uint64) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().GetSensors(b.conn.ctx, &platformv1.BMCGetSensorsRequest{ProfileId: profileID})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// GetSystemInfo reads the inventory of a device profile's host: maker,
// product, serial number, firmware and BIOS versions, power state and health.
func (b *BMCBinding) GetSystemInfo(profileID uint64) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().GetSystemInfo(b.conn.ctx, &platformv1.BMCGetSystemInfoRequest{ProfileId: profileID})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// Provision starts a bare-metal install on a device profile's server through
// its BMC. isoURL names the installer image; empty leaves the choice to the
// server's configured default.
func (b *BMCBinding) Provision(profileID uint64, isoURL string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().Provision(b.conn.ctx, &platformv1.BMCProvisionRequest{
		ProfileId: profileID,
		IsoUrl:    strings.TrimSpace(isoURL),
	})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// ProvisionStatus reads the progress of the bare-metal install on a device
// profile's server: its stage, message and timestamps.
func (b *BMCBinding) ProvisionStatus(profileID uint64) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().ProvisionStatus(b.conn.ctx, &platformv1.BMCProvisionStatusRequest{ProfileId: profileID})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// GetWebCertificate reads the certificate the BMC's web interface serves.
func (b *BMCBinding) GetWebCertificate(profileID uint64) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.BMC().GetWebCertificate(b.conn.ctx, &platformv1.BMCGetWebCertificateRequest{ProfileId: profileID})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}
