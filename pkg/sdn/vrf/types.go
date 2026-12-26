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

// Package vrf assigns each tenant an IP-VRF of the network plan and keeps
// the assignment: a tenant VRF number (1-netplan.MaxTenantVRF) and the
// L3VNI the plan derives from it.
package vrf

import "fmt"

// VRF is a tenant's IP-VRF in one environment.
type VRF struct {
	// TenantID is the tenant the VRF belongs to.
	TenantID string `json:"tenant_id"`
	// Name is the VRF's name, derived from Number (see Name).
	Name string `json:"name"`
	// Number is the tenant VRF number, 1-netplan.MaxTenantVRF.
	Number uint32 `json:"number"`
	// L3VNI is the VRF's L3VNI in the plan's environment.
	L3VNI uint32 `json:"l3vni"`
}

// Name returns the name of tenant VRF number n. It is derived from the
// number, never from the tenant's name, so it is stable, unique in an
// environment and short enough for a Linux interface name.
func Name(n uint32) string {
	return fmt.Sprintf("vrf-t%d", n)
}
