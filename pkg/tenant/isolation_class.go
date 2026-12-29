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

package tenant

// IsolationClass says how a tenant's records are kept apart from those of
// other parties. The zero value means that the tenant shows no class.
type IsolationClass string

const (
	// IsolationClassSharedNetwork is a tenant on a cluster shared with other
	// tenants, whose groups are confined to its own serving set.
	IsolationClassSharedNetwork IsolationClass = "shared-network"

	// IsolationClassDedicatedCluster is a tenant with a cluster engine of its
	// own and no shared system store.
	IsolationClassDedicatedCluster IsolationClass = "dedicated-cluster"
)

// Valid reports whether c is one of the two isolation classes. The zero value
// is not one.
func (c IsolationClass) Valid() bool {
	switch c {
	case IsolationClassSharedNetwork, IsolationClassDedicatedCluster:
		return true
	default:
		return false
	}
}

// ParseIsolationClass returns the isolation class that value names. It accepts
// only the exact words and returns ErrInvalidIsolationClass for any other
// value, the empty string included.
func ParseIsolationClass(value string) (IsolationClass, error) {
	c := IsolationClass(value)
	if !c.Valid() {
		return "", ErrInvalidIsolationClass{Value: value}
	}
	return c, nil
}
