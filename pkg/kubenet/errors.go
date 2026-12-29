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

package kubenet

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrNotBuilt is returned by NewReserver in a build without the `kubernetes`
// tag.
var ErrNotBuilt = errors.New("kubenet: not built into this binary: " +
	"rebuild with -tags kubernetes (make build WITH_KUBERNETES=1)")

// ErrRequired is returned when a required input is missing. The empty VRF is
// refused with it, because it is the platform's own scope.
type ErrRequired struct {
	// Field names the missing input.
	Field string
}

// Error implements the error interface.
func (e ErrRequired) Error() string {
	return fmt.Sprintf("kubenet: %s is required", e.Field)
}

// ErrRangeExhausted is returned when no free prefix of the asked length is
// left for the VRF in the tenant range.
type ErrRangeExhausted struct {
	// VRF is the VRF the range was asked for.
	VRF string
	// Bits is the asked prefix length.
	Bits int
	// Within is the tenant range that was searched.
	Within netip.Prefix
}

// Error implements the error interface.
func (e ErrRangeExhausted) Error() string {
	return fmt.Sprintf("kubenet: VRF %q has no free /%d left in %s", e.VRF, e.Bits, e.Within)
}

// ErrRangeSize is returned when an asked prefix length is missing or cannot
// be a range inside the tenant range.
type ErrRangeSize struct {
	// Range names the range: "pod" or "service".
	Range string
	// Bits is the refused prefix length.
	Bits int
	// Min and Max bound the accepted lengths.
	Min, Max int
}

// Error implements the error interface.
func (e ErrRangeSize) Error() string {
	return fmt.Sprintf("kubenet: %s range length /%d is outside /%d-/%d", e.Range, e.Bits, e.Min, e.Max)
}

// ErrRangeInUse is returned when a range is released while an address of it
// is allocated.
type ErrRangeInUse struct {
	// VRF and Cluster name the cluster.
	VRF, Cluster string
	// PoolID is the pool that still holds an address.
	PoolID string
}

// Error implements the error interface.
func (e ErrRangeInUse) Error() string {
	return fmt.Sprintf("kubenet: cluster %q of VRF %q: pool %s still holds allocated addresses",
		e.Cluster, e.VRF, e.PoolID)
}

// ErrClusterUnknown is returned when a cluster holds no ranges in the VRF.
type ErrClusterUnknown struct {
	// VRF and Cluster name the cluster.
	VRF, Cluster string
}

// Error implements the error interface.
func (e ErrClusterUnknown) Error() string {
	return fmt.Sprintf("kubenet: cluster %q holds no ranges in VRF %q", e.Cluster, e.VRF)
}
