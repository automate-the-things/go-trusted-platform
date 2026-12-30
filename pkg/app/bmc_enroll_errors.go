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
	"errors"
	"fmt"
	"net"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// ErrBMCEnrollNoTrustResolver is returned when EnrollBMC is called but the
// app does not have a configured trust resolver for the BMC class.
type ErrBMCEnrollNoTrustResolver struct{}

func (e ErrBMCEnrollNoTrustResolver) Error() string {
	return "app: BMC enrollment requires a trust resolver; call BootstrapTrust or configure trust.bmc before enrolling"
}

// bmcTrustResolverError is returned when a trust configuration is present and
// the trust resolver cannot be built from it. It also matches
// ErrBMCEnrollNoTrustResolver.
type bmcTrustResolverError struct {
	cause error
}

func (e bmcTrustResolverError) Error() string {
	return fmt.Sprintf("app: BMC operation refused: the trust configuration cannot be used: %v", e.cause)
}

func (e bmcTrustResolverError) Unwrap() []error {
	return []error{ErrBMCEnrollNoTrustResolver{}, e.cause}
}

// bmcDNSRegisterError is returned when the dns-register step fails. It also
// matches ErrBMCEnrollCredStore, the type this step returned before it had an
// error of its own.
type bmcDNSRegisterError struct {
	deviceID uint64
	host     string
	cause    error
}

func (e bmcDNSRegisterError) Error() string {
	msg := fmt.Sprintf("app: BMC enrollment (device %d): DNS registration of %q failed: %v", e.deviceID, e.host, e.cause)
	if net.ParseIP(e.host) == nil {
		msg += "; the BMC is configured by host name and an address record needs its IP address: configure the IP address or disable dns-register"
	}
	return msg
}

func (e bmcDNSRegisterError) Unwrap() error {
	return ErrBMCEnrollCredStore{DeviceID: e.deviceID, Cause: e.cause}
}

// ErrBMCEnrollFactoryCert is returned when the enrollment ceremony cannot
// fetch the BMC's existing factory TLS certificate.
type ErrBMCEnrollFactoryCert struct {
	DeviceID uint64
	Cause    error
}

func (e ErrBMCEnrollFactoryCert) Error() string {
	return fmt.Sprintf("app: BMC enrollment (device %d): factory cert fetch failed: %v", e.DeviceID, e.Cause)
}

func (e ErrBMCEnrollFactoryCert) Unwrap() error { return e.Cause }

// ErrBMCEnrollCertVerify is returned when the newly deployed BMC certificate
// fails chain verification against the issuing CA.
type ErrBMCEnrollCertVerify struct {
	DeviceID uint64
	Cause    error
}

func (e ErrBMCEnrollCertVerify) Error() string {
	return fmt.Sprintf("app: BMC enrollment (device %d): newly deployed cert verification failed: %v", e.DeviceID, e.Cause)
}

func (e ErrBMCEnrollCertVerify) Unwrap() error { return e.Cause }

// ErrBMCEnrollNoInternalZone is returned when dns-register is requested but
// DNSConfig.InternalServer.Zone.Name is unset so no A record target zone can
// be determined.
type ErrBMCEnrollNoInternalZone struct {
	DeviceID uint64
}

func (e ErrBMCEnrollNoInternalZone) Error() string {
	return fmt.Sprintf("app: BMC enrollment (device %d): dns-register enabled but dns.internal.zone.name is not configured", e.DeviceID)
}

// ErrBMCEnrollCredStore is returned when writing to the BMC credential store
// fails during enrollment.
type ErrBMCEnrollCredStore struct {
	DeviceID uint64
	Cause    error
}

func (e ErrBMCEnrollCredStore) Error() string {
	return fmt.Sprintf("app: BMC enrollment (device %d): credential store write failed: %v", e.DeviceID, e.Cause)
}

func (e ErrBMCEnrollCredStore) Unwrap() error { return e.Cause }

// ErrBMCEnrollDeviceSave is returned when the device entity cannot be
// updated with the BMCEnrollment stamp at the end of the ceremony.
type ErrBMCEnrollDeviceSave struct {
	DeviceID uint64
	Cause    error
}

func (e ErrBMCEnrollDeviceSave) Error() string {
	return fmt.Sprintf("app: BMC enrollment (device %d): device save failed: %v", e.DeviceID, e.Cause)
}

func (e ErrBMCEnrollDeviceSave) Unwrap() error { return e.Cause }

// ErrBMCEnrollDeviceLoad is returned when the device entity cannot be
// loaded by ID at the start of the device-stamp step.
type ErrBMCEnrollDeviceLoad struct {
	DeviceID uint64
	Cause    error
}

func (e ErrBMCEnrollDeviceLoad) Error() string {
	return fmt.Sprintf("app: BMC enrollment (device %d): device load failed: %v", e.DeviceID, e.Cause)
}

func (e ErrBMCEnrollDeviceLoad) Unwrap() error { return e.Cause }

// BMCDeviceNotFound reports whether the load failed because the ID names
// no device (a datastore not-found, or a loader that returned no device),
// so a transport that cannot import this package answers it as not found.
// Any other cause, such as a datastore fault, is the server's error.
func (e ErrBMCEnrollDeviceLoad) BMCDeviceNotFound() bool {
	return errors.Is(e.Cause, datastore.ErrRecordNotFound)
}
