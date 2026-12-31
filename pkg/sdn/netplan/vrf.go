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

package netplan

// IP-VRF numbers. Each L3VNI is computed, so it names one environment and one
// VRF and never equals an overlay VNI; a clash would join two networks. A
// tenant's IP-VRF in environment E
// carries the L3VNI l3vniBase + E·VNIBlock + t, where t is the tenant's VRF
// number, 1-MaxTenantVRF. t = 0 is the platform-services VRF of the
// environment. With E at most MaxEnvironment (40) the largest L3VNI is
// 14,099,999, below the 24-bit VNI limit (16,777,215), and every L3VNI is
// above every overlay VNI E·VNIBlock+n (at most 4,099,999).
const (
	// l3vniBase is the first L3VNI: the platform-services VRF of
	// environment 0, which is not a valid environment.
	l3vniBase uint32 = 10_000_000

	// MaxTenantVRF is the highest tenant VRF number in an environment.
	MaxTenantVRF uint32 = VNIBlock - 1
)

// PlatformL3VNI returns the L3VNI of the platform-services VRF of the
// plan's environment: l3vniBase + E·VNIBlock. It maps to no tenant VRF
// number.
func (p *Plan) PlatformL3VNI() uint32 {
	return l3vniBase + uint32(p.env.ID)*VNIBlock
}

// TenantL3VNI returns the L3VNI of tenant VRF number t in the plan's
// environment. A t outside 1-MaxTenantVRF is refused with ErrVRFNumber.
func (p *Plan) TenantL3VNI(t uint32) (uint32, error) {
	if t < 1 || t > MaxTenantVRF {
		return 0, ErrVRFNumber{Number: t}
	}
	return p.PlatformL3VNI() + t, nil
}

// TenantVRFNumber returns the tenant VRF number an L3VNI carries. An L3VNI
// outside the tenant range of the plan's environment (another environment's,
// the platform-services VRF's, or not an L3VNI at all) is refused with
// ErrVRFNumber.
func (p *Plan) TenantVRFNumber(l3vni uint32) (uint32, error) {
	base := p.PlatformL3VNI()
	if l3vni <= base || l3vni > base+MaxTenantVRF {
		return 0, ErrVRFNumber{L3VNI: l3vni, Environment: p.env.ID}
	}
	return l3vni - base, nil
}
