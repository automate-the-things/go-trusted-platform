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

// Package kubenet takes the network ranges of a Kubernetes cluster from the
// tenant's IPAM (SPEC row kubernetes-network).
//
// A cluster has a Pod range and a service range. Both are IPAM pools in the
// tenant's VRF, inside the tenant range of the network plan, and overlap no
// other pool of that VRF. Clusters of different VRFs may hold the same range.
//
// The package does its work only under the `kubernetes` build tag. Without
// the tag, NewReserver returns ErrNotBuilt.
package kubenet
