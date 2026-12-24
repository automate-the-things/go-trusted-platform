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

package policy

import (
	"context"
	"fmt"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// ErrAdmissionZone is returned when a device profile names a zone a device
// may not be admitted onto as an access port.
type ErrAdmissionZone struct {
	// Zone is the zone the profile named.
	Zone zone.Zone
	// Reason says why the zone is refused.
	Reason string
}

// Error implements the error interface.
func (e ErrAdmissionZone) Error() string {
	return fmt.Sprintf("policy: a device cannot be admitted onto zone %q: %s", e.Zone, e.Reason)
}

// Admission refusal reasons, as the sdn_port policy gives them in its
// admission_zone violation (ErrAdmissionZone.Reason).
const (
	admissionUndeclared = "the zone is not declared"
	admissionOOB        = "it is the out-of-band zone (BMCs only)"
	admissionTransit    = "transit carries the gateway edge only"
	admissionFabric     = "fabric is the VXLAN underlay; a device joins it as a VTEP, not as an access port"
	admissionLifecycle  = "it is a lifecycle zone with its own phase (provisioning, quarantine)"
	admissionControl    = "control-plane admits a device only when the zone set opens an audited privileged path into it"
)

// ValidateAdmissionZone decides whether a device may be admitted as an access
// port onto zone z, the zone its profile names explicitly, given the resolved
// zone set. The rule lives in the evidence engine's sdn_port policy
// (pkg/policy/opa/policies/sdn_port.rego, #2612), which d evaluates; a nil
// d, or a decider error, refuses the zone. The rule:
//
//   - the zone must be declared;
//   - never the out-of-band zone (management), transit or fabric;
//   - never a lifecycle zone: provisioning and quarantine are entered through
//     their own phases, not by admission;
//   - control-plane only when the zone set opens an audited privileged path
//     into it (zone.PrivilegedPaths), so naming it in a profile cannot skip
//     the privileged_access audit;
//   - any other zone (storage, backup, hypervisor, an owner-defined zone) is
//     allowed.
func ValidateAdmissionZone(ctx context.Context, d PortDecider, zones []zone.ZoneConfig, z zone.Zone) error {
	if d == nil {
		return ErrPortDeciderRequired
	}
	// An empty zone names no declared zone: refuse it before asking the
	// decider, so a decider that is silent on it cannot admit it.
	if z == "" {
		return ErrAdmissionZone{Zone: z, Reason: admissionUndeclared}
	}
	// The question names no certificate: only the admission_zone verdict
	// is read, so the absent tenant is not a refusal here.
	decision, err := d.DecidePort(ctx, PortEvidence{Zones: zones, AdmissionZone: z})
	if err != nil {
		return &WrappedError{Msg: "port decision failed", Err: err}
	}
	if v, ok := decision.Violation(PortRuleAdmissionZone); ok {
		return ErrAdmissionZone{Zone: z, Reason: v.Message}
	}
	return nil
}

// ValidateAdmissionZone applies ValidateAdmissionZone to the manager's
// resolved zone set. A manager configured without a zone set uses the
// built-in zones, which open no privileged path.
func (m *ZoneFlowManager) ValidateAdmissionZone(z zone.Zone) error {
	m.mu.RLock()
	zones, d := m.zones, m.decider
	m.mu.RUnlock()
	if len(zones) == 0 {
		zones = zone.Defaults()
	}
	return ValidateAdmissionZone(context.Background(), d, zones, z)
}

// SetPortDecider sets the PortDecider ValidateAdmissionZone asks (#2612).
// Without one every admission zone is refused with ErrPortDeciderRequired.
func (m *ZoneFlowManager) SetPortDecider(d PortDecider) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.decider = d
}

// portDecider returns the PortDecider set on the manager, if any.
func (m *ZoneFlowManager) portDecider() PortDecider {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.decider
}
