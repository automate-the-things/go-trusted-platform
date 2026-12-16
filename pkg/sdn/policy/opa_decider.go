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

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// SDNPortPolicy is the name of the evidence engine's port policy
// (pkg/policy/opa/policies/sdn_port.rego).
const SDNPortPolicy = "sdn_port"

// The rules of the port policy's violations.
const (
	PortRuleTenantMissing   = "tenant_missing"
	PortRuleZoneNotDeclared = "zone_not_declared"
	PortRuleAdmissionZone   = "admission_zone"
)

// OPAPortDecider decides ports with the sdn_port policy of the shared
// evidence engine (#2612).
type OPAPortDecider struct {
	engine opa.PolicyEngine
	owned  bool
}

// NewOPAPortDecider returns a decider over an initialized engine; the
// engine stays the caller's.
func NewOPAPortDecider(engine opa.PolicyEngine) (*OPAPortDecider, error) {
	if engine == nil {
		return nil, ErrPortDeciderRequired
	}
	return &OPAPortDecider{engine: engine}, nil
}

// NewEmbeddedPortDecider returns a decider on an engine of its own holding
// the embedded policy set only: the decider of a process with no datastore
// in reach. A build without the opa tag gets the engine's ErrOPANotBuilt.
func NewEmbeddedPortDecider(ctx context.Context) (*OPAPortDecider, error) {
	return NewPortDecider(ctx, nil)
}

// NewPortDecider returns a decider on an engine of its own whose modules are
// those of src (the policy store) loaded over the embedded set (#2612): a
// stored sdn_port module is the decision, and without one the embedded
// module is. A nil src gives the embedded set only. Close releases the
// engine.
func NewPortDecider(ctx context.Context, src opa.ModuleSource) (*OPAPortDecider, error) {
	engine := opa.NewOPAEngine()
	if src != nil {
		if err := engine.SetModuleSource(src); err != nil {
			return nil, fmt.Errorf("sdn port decider: %w", err)
		}
	}
	if err := engine.Initialize(ctx, &config.PolicyConfig{Engine: config.PolicyEngineOPA}); err != nil {
		return nil, fmt.Errorf("sdn port decider: %w", err)
	}
	return &OPAPortDecider{engine: engine, owned: true}, nil
}

// Close closes the engine when the decider built it.
func (d *OPAPortDecider) Close() error {
	if d == nil || !d.owned {
		return nil
	}
	return d.engine.Close()
}

// DecidePort evaluates the port policy on the evidence. The quarantine zone
// and the privileged paths are resolved from evidence.Zones here, so the
// policy judges facts only.
func (d *OPAPortDecider) DecidePort(ctx context.Context, evidence PortEvidence) (*PortDecision, error) {
	if d == nil || d.engine == nil {
		return nil, ErrPortDeciderRequired
	}
	result, err := d.engine.Evaluate(ctx, SDNPortPolicy, portInput(evidence))
	if err != nil {
		return nil, fmt.Errorf("sdn port policy: %w", err)
	}
	decision := &PortDecision{Allowed: result.Allowed, Zone: evidence.Zone}
	for _, v := range result.Violations {
		pv := PortViolation{Rule: v.Rule, Message: v.Message}
		if z, ok := v.Details["zone"].(string); ok {
			pv.Zone = zone.Zone(z)
		}
		if v.Rule == PortRuleZoneNotDeclared && pv.Zone != "" {
			decision.Zone = pv.Zone
		}
		decision.Violations = append(decision.Violations, pv)
	}
	return decision, nil
}

// portInput is the sdn_port policy's input for the evidence.
func portInput(evidence PortEvidence) map[string]interface{} {
	zones := make([]interface{}, 0, len(evidence.Zones))
	for _, z := range evidence.Zones {
		zones = append(zones, map[string]interface{}{
			"name":           string(z.Name),
			"oob":            z.OOB,
			"lifecycle_role": string(z.LifecycleRole),
		})
	}
	paths := []interface{}{}
	for _, p := range zone.PrivilegedPaths(evidence.Zones) {
		paths = append(paths, map[string]interface{}{"from": string(p.From), "to": string(p.To)})
	}
	input := map[string]interface{}{
		"tenant":           evidence.Tenant,
		"zone":             string(evidence.Zone),
		"zones":            zones,
		"privileged_paths": paths,
	}
	if q, err := zone.ZoneForRole(evidence.Zones, zone.LifecycleRoleQuarantine); err == nil {
		input["quarantine_zone"] = string(q)
	}
	if evidence.AdmissionZone != "" {
		input["admission_zone"] = string(evidence.AdmissionZone)
	}
	return input
}
