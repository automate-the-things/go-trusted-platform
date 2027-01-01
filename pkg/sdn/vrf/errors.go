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

package vrf

import (
	"fmt"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
)

// ErrVRFExhausted is returned by Attach when every tenant VRF number of the
// environment is assigned.
type ErrVRFExhausted struct {
	// PlatformL3VNI is the platform-services L3VNI of the environment, which
	// names the exhausted range.
	PlatformL3VNI uint32
}

// Error implements error.
func (e ErrVRFExhausted) Error() string {
	return fmt.Sprintf("vrf: all %d tenant VRF numbers above L3VNI %d are assigned",
		netplan.MaxTenantVRF, e.PlatformL3VNI)
}

// ErrVRFNotFound is returned when a tenant has no VRF record.
// ErrContended is returned when other daemons changed the records in every
// one of the attempts an operation makes. Nothing was changed for the tenant,
// and a later call may succeed.
type ErrContended struct {
	// TenantID is the tenant the operation was for.
	TenantID string
	// Attempts is the number of attempts made.
	Attempts int
}

// Error implements error.
func (e ErrContended) Error() string {
	return fmt.Sprintf("vrf: tenant %q: other daemons changed the records in each of %d attempts",
		e.TenantID, e.Attempts)
}

type ErrVRFNotFound struct {
	// TenantID is the tenant without a record.
	TenantID string
}

// Error implements error.
func (e ErrVRFNotFound) Error() string {
	return fmt.Sprintf("vrf: tenant %q has no VRF", e.TenantID)
}

// ErrRecord is returned when a stored VRF record does not decode or does
// not fit: its id, number and L3VNI disagree, it names no tenant, or two
// records name one tenant. Such a record is never skipped: a skipped record
// would hand its number out twice.
type ErrRecord struct {
	// ID is the stored record's id.
	ID uint64
	// Reason says what is wrong with it.
	Reason string
}

// Error implements error.
func (e ErrRecord) Error() string {
	return fmt.Sprintf("vrf: stored record %d: %s", e.ID, e.Reason)
}

// ErrPageToken is returned when the store's client answers a list with a page
// token it already returned. Following it would never end, and stopping there
// would leave records out, whose numbers would then be handed out twice.
type ErrPageToken struct {
	// Token is the repeated page token.
	Token string
}

// Error implements error.
func (e ErrPageToken) Error() string {
	return fmt.Sprintf("vrf: list repeated page token %q", e.Token)
}

// ErrTenantID is returned when a tenant id is empty.
type ErrTenantID struct{}

// Error implements error.
func (ErrTenantID) Error() string {
	return "vrf: tenant id is empty"
}

// ErrConfig is returned by a constructor given a nil dependency.
type ErrConfig struct {
	// Reason says what is missing.
	Reason string
}

// Error implements error.
func (e ErrConfig) Error() string {
	return "vrf: " + e.Reason
}
