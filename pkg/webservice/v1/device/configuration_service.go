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

package device

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
)

// ConfigurationService answers an enrolled device's request for the platform
// configuration of the profile bound to it. The device is the one whose
// recorded IDevID the caller presents, never a value in the request, so a
// device reads only its own configuration.
type ConfigurationService struct {
	devices  BootIdentityResolver
	profiles BootProfileFinder
	ca       BootCABundle
}

// NewConfigurationService returns nil when any dependency is missing.
func NewConfigurationService(devices BootIdentityResolver, profiles BootProfileFinder, ca BootCABundle) *ConfigurationService {
	if devices == nil || profiles == nil || ca == nil {
		return nil
	}
	return &ConfigurationService{devices: devices, profiles: profiles, ca: ca}
}

// Configuration returns the configuration for the device enrolled as identity
// when presented is its recorded IDevID. The certificate is checked before the
// device's state, so only the device itself learns whether it is revoked. A
// quarantined device is answered: quarantine is enforced on its network port.
func (s *ConfigurationService) Configuration(ctx context.Context, identity string, presented *x509.Certificate) (*provisioning.ConfigurationResponse, error) {
	if identity == "" || presented == nil {
		return nil, ErrConfigurationRefused{Identity: identity, Reason: "no client certificate presented"}
	}
	dev, err := s.devices.ResolveIdentity(ctx, identity)
	if err != nil {
		var unknown *device.IdentityNotFoundError
		if errors.As(err, &unknown) {
			return nil, ErrConfigurationRefused{Identity: identity, Reason: "no device is enrolled under this name", Cause: err}
		}
		return nil, ErrConfigurationUnavailable{Reason: "device lookup failed", Cause: err}
	}
	bundlePEM, err := s.ca.CABundle()
	if err != nil {
		return nil, ErrConfigurationUnavailable{Reason: "platform CA bundle unavailable", Cause: err}
	}
	if err := verifyRecordedIDevID(dev, presented, bundlePEM); err != nil {
		var refused ErrBootRefused
		if errors.As(err, &refused) {
			return nil, ErrConfigurationRefused{Identity: identity, Reason: refused.Reason, Cause: refused.Cause}
		}
		return nil, ErrConfigurationUnavailable{Reason: "recorded IDevID could not be checked", Cause: err}
	}
	if dev.State == entities.DeviceStateRevoked || dev.State == entities.DeviceStateSuspended {
		return nil, ErrConfigurationRefused{Identity: identity, Reason: "device is " + string(dev.State)}
	}

	profile, err := s.profiles.FindProfileForDevice(ctx, dev)
	if err != nil {
		var unbound device.ErrNoProfileForDevice
		if errors.As(err, &unbound) {
			return nil, ErrConfigurationUnbound{Serial: dev.Serial}
		}
		return nil, ErrConfigurationUnavailable{Reason: "profile lookup failed", Cause: err}
	}
	if profile.Config == nil {
		return nil, ErrConfigurationUnbound{Serial: dev.Serial}
	}
	config, err := json.Marshal(profile.Config)
	if err != nil {
		return nil, ErrConfigurationUnavailable{Reason: "stored configuration does not encode", Cause: err}
	}
	return &provisioning.ConfigurationResponse{SerialNumber: dev.Serial, Config: config}, nil
}
