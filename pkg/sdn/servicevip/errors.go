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

	// ErrKind is returned for a service kind the package does not know.
	ErrKind = errors.New("servicevip: unknown service kind")
)
