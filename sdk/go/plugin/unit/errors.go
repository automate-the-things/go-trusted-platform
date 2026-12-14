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

package unit

import (
	"errors"
	"fmt"
)

var (
	// ErrAddressNotGranted is returned when a unit asks to listen on an
	// address its grant does not name.
	ErrAddressNotGranted = errors.New("unit: listen address not in grant")

	// ErrNotSystemTenant is returned when a grant names a tenant other than
	// the system tenant.
	ErrNotSystemTenant = errors.New("unit: grant is not for the system tenant")

	// ErrInvalidGrant is returned for a grant that cannot be enforced: no
	// unit name, a listen entry that is not an IP literal and port, or an
	// empty store namespace.
	ErrInvalidGrant = errors.New("unit: invalid grant")

	// ErrNoStore is returned when a host is built without the system
	// tenant's key-value client.
	ErrNoStore = errors.New("unit: no store client")

	// ErrInvalidKind is returned for an empty entity kind or one that
	// carries the namespace separator.
	ErrInvalidKind = errors.New("unit: invalid entity kind")
)

// AddressError reports a refused listen address. It matches
// ErrAddressNotGranted with errors.Is.
type AddressError struct {
	Unit string
	Addr string
}

func (e *AddressError) Error() string {
	return fmt.Sprintf("unit %q: listen address %q not in grant", e.Unit, e.Addr)
}

// Is reports whether target is ErrAddressNotGranted.
func (e *AddressError) Is(target error) bool { return target == ErrAddressNotGranted }
