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

//go:build !kubernetes

package kubenet

import (
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
)

// Reserver is never built without the `kubernetes` tag.
type Reserver struct{}

// NewReserver returns ErrNotBuilt: this build has no Kubernetes support.
func NewReserver(_ ipam.Allocator, _ *netplan.Plan) (*Reserver, error) {
	return nil, ErrNotBuilt
}
