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

package servicevip

import "errors"

var (
	// ErrNoAddress is returned for a cluster service with no address, and
	// for an endpoint with no address of the service address's family.
	ErrNoAddress = errors.New("servicevip: no usable address")

	// ErrProtocol is returned for a port that is neither TCP nor UDP.
	ErrProtocol = errors.New("servicevip: unsupported protocol")

	// ErrUnknownVRF is returned for a VRF the node pipeline has no match
	// for. A flow without that match would apply to every tenant.
	ErrUnknownVRF = errors.New("servicevip: unknown VRF")

	// ErrZone is returned for a VRF without two different conntrack zones.
	// Zone 0 is the one every other user of the switch shares.
	ErrZone = errors.New("servicevip: unusable conntrack zones")

	// ErrNoSourcePort is returned for a service that has every port a
	// connection of an endpoint to itself could be given as its source.
	ErrNoSourcePort = errors.New("servicevip: no free source port")

	// ErrKind is returned for a service kind the package does not know.
	ErrKind = errors.New("servicevip: unknown service kind")

	// ErrTooManyEndpoints is returned for a service whose ready instances
	// do not fit the one OpenFlow message that installs a select group.
	ErrTooManyEndpoints = errors.New("servicevip: too many endpoints")
)
