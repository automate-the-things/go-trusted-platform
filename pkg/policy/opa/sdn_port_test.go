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

//go:build opa

package opa

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The admission refusal reasons of pkg/sdn/policy/admission.go. The port
// policy returns them verbatim as the violation message, so the Go decider
// can hand them back in ErrAdmissionZone unchanged (#2612).
const (
	sdnAdmissionUndeclared = "the zone is not declared"
	sdnAdmissionOOB        = "it is the out-of-band zone (BMCs only)"
	sdnAdmissionTransit    = "transit carries the gateway edge only"
	sdnAdmissionFabric     = "fabric is the VXLAN underlay; a device joins it as a VTEP, not as an access port"
	sdnAdmissionLifecycle  = "it is a lifecycle zone with its own phase (provisioning, quarantine)"
	sdnAdmissionControl    = "control-plane admits a device only when the zone set opens an audited privileged path into it"
)

// sdnZones is the built-in zone set as the port policy's input carries it:
// name, the OOB flag and the lifecycle role.
func sdnZones() []interface{} {
	return []interface{}{
		map[string]interface{}{"name": "transit"},
		map[string]interface{}{"name": "fabric"},
		map[string]interface{}{"name": "management", "oob": true},
		map[string]interface{}{"name": "hypervisor"},
		map[string]interface{}{"name": "quarantine", "lifecycle_role": "quarantine"},
		map[string]interface{}{"name": "provisioning", "lifecycle_role": "provisioning"},
		map[string]interface{}{"name": "control-plane"},
		map[string]interface{}{"name": "storage"},
		map[string]interface{}{"name": "backup"},
		map[string]interface{}{"name": "lab"},
	}
}

func evalSDNPort(t *testing.T, input map[string]interface{}) *EvaluationResult {
	t.Helper()
	engine := NewOPAEngine()
	require.NoError(t, engine.Initialize(context.Background(), &config.PolicyConfig{Engine: config.PolicyEngineOPA}))
	t.Cleanup(func() { _ = engine.Close() })

	result, err := engine.Evaluate(context.Background(), "sdn_port", input)
	require.NoError(t, err)
	for _, v := range result.Violations {
		assert.Equal(t, SeverityError, v.Severity, "violation %q", v.Rule)
	}
	return result
}

func TestSDNPortPolicy_DeclaredZoneAllowed(t *testing.T) {
	result := evalSDNPort(t, map[string]interface{}{
		"tenant":          "acme",
		"zone":            "storage",
		"zones":           sdnZones(),
		"quarantine_zone": "quarantine",
	})
	assert.True(t, result.Allowed)
	assert.Empty(t, result.Violations)
}

func TestSDNPortPolicy_UndeclaredZoneQuarantined(t *testing.T) {
	tests := []struct {
		name       string
		quarantine interface{}
		want       string
	}{
		{"resolved quarantine zone", "isolation", "isolation"},
		{"no quarantine zone falls back to the built-in", nil, "quarantine"},
		{"empty quarantine zone falls back to the built-in", "", "quarantine"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := map[string]interface{}{
				"tenant": "acme",
				"zone":   "nowhere",
				"zones":  sdnZones(),
			}
			if tt.quarantine != nil {
				input["quarantine_zone"] = tt.quarantine
			}
			result := evalSDNPort(t, input)
			assert.False(t, result.Allowed)
			require.Len(t, result.Violations, 1)
			v := result.Violations[0]
			assert.Equal(t, "zone_not_declared", v.Rule)
			assert.Equal(t, tt.want, v.Details["zone"], "placement zone")
			assert.Equal(t, "nowhere", v.Details["certificate_zone"])
		})
	}
}

func TestSDNPortPolicy_NoZoneAllowedZoneless(t *testing.T) {
	for name, input := range map[string]map[string]interface{}{
		"absent": {"tenant": "acme", "zones": sdnZones()},
		"empty":  {"tenant": "acme", "zone": "", "zones": sdnZones()},
	} {
		t.Run(name, func(t *testing.T) {
			result := evalSDNPort(t, input)
			assert.True(t, result.Allowed)
			assert.Empty(t, result.Violations)
		})
	}
}

// ExtractPolicy checks the certificate zone only against a configured zone
// set; with none, any zone is taken as it is.
func TestSDNPortPolicy_NoZoneSetSkipsDeclaredCheck(t *testing.T) {
	for name, input := range map[string]map[string]interface{}{
		"zones absent": {"tenant": "acme", "zone": "nowhere"},
		"zones empty":  {"tenant": "acme", "zone": "nowhere", "zones": []interface{}{}},
	} {
		t.Run(name, func(t *testing.T) {
			result := evalSDNPort(t, input)
			assert.True(t, result.Allowed)
			assert.Empty(t, result.Violations)
		})
	}
}

func TestSDNPortPolicy_AdmissionZone(t *testing.T) {
	cpPath := []interface{}{map[string]interface{}{"from": "lab", "to": "control-plane"}}
	mgmtPath := []interface{}{map[string]interface{}{"from": "lab", "to": "management"}}
	tests := []struct {
		name   string
		zone   string
		paths  []interface{}
		reason string // empty: admitted
	}{
		{"undeclared", "nowhere", nil, sdnAdmissionUndeclared},
		{"out-of-band", "management", nil, sdnAdmissionOOB},
		{"transit", "transit", nil, sdnAdmissionTransit},
		{"fabric", "fabric", nil, sdnAdmissionFabric},
		{"provisioning lifecycle", "provisioning", nil, sdnAdmissionLifecycle},
		{"quarantine lifecycle", "quarantine", nil, sdnAdmissionLifecycle},
		{"control-plane without a privileged path", "control-plane", nil, sdnAdmissionControl},
		{"control-plane with a path into management only", "control-plane", mgmtPath, sdnAdmissionControl},
		{"control-plane with a privileged path", "control-plane", cpPath, ""},
		{"storage", "storage", nil, ""},
		{"backup", "backup", nil, ""},
		{"hypervisor", "hypervisor", nil, ""},
		{"owner-defined zone", "lab", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := map[string]interface{}{
				"tenant":         "acme",
				"zones":          sdnZones(),
				"admission_zone": tt.zone,
			}
			if tt.paths != nil {
				input["privileged_paths"] = tt.paths
			}
			result := evalSDNPort(t, input)
			if tt.reason == "" {
				assert.True(t, result.Allowed)
				assert.Empty(t, result.Violations)
				return
			}
			assert.False(t, result.Allowed)
			require.Len(t, result.Violations, 1)
			v := result.Violations[0]
			assert.Equal(t, "admission_zone", v.Rule)
			assert.Equal(t, tt.reason, v.Message)
			assert.Equal(t, tt.zone, v.Details["zone"])
		})
	}
}

// A zone that matches several refusals gets the first only, in the order
// of ValidateAdmissionZone: undeclared, out-of-band, transit, fabric,
// lifecycle zone, control-plane.
func TestSDNPortPolicy_AdmissionZone_FirstRefusalOnly(t *testing.T) {
	tests := []struct {
		name   string
		cfg    map[string]interface{}
		reason string
	}{
		{"out-of-band before transit", map[string]interface{}{"name": "transit", "oob": true}, sdnAdmissionOOB},
		{"out-of-band before lifecycle", map[string]interface{}{"name": "lab", "oob": true, "lifecycle_role": "quarantine"}, sdnAdmissionOOB},
		{"transit before lifecycle", map[string]interface{}{"name": "transit", "lifecycle_role": "provisioning"}, sdnAdmissionTransit},
		{"fabric before lifecycle", map[string]interface{}{"name": "fabric", "lifecycle_role": "provisioning"}, sdnAdmissionFabric},
		{"lifecycle before control-plane", map[string]interface{}{"name": "control-plane", "lifecycle_role": "quarantine"}, sdnAdmissionLifecycle},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := evalSDNPort(t, map[string]interface{}{
				"tenant":         "acme",
				"zones":          []interface{}{tt.cfg},
				"admission_zone": tt.cfg["name"],
			})
			assert.False(t, result.Allowed)
			require.Len(t, result.Violations, 1)
			assert.Equal(t, tt.reason, result.Violations[0].Message)
		})
	}
}

// ValidateAdmissionZone takes the first zone of a name; a later duplicate
// does not change the decision.
func TestSDNPortPolicy_AdmissionZone_FirstDeclarationWins(t *testing.T) {
	result := evalSDNPort(t, map[string]interface{}{
		"tenant": "acme",
		"zones": []interface{}{
			map[string]interface{}{"name": "lab"},
			map[string]interface{}{"name": "lab", "oob": true},
		},
		"admission_zone": "lab",
	})
	assert.True(t, result.Allowed)
	assert.Empty(t, result.Violations)
}

func TestSDNPortPolicy_UndeclaredAndAdmissionBothReported(t *testing.T) {
	result := evalSDNPort(t, map[string]interface{}{
		"tenant":         "acme",
		"zone":           "nowhere",
		"zones":          sdnZones(),
		"admission_zone": "transit",
	})
	assert.False(t, result.Allowed)
	rules := make([]string, 0, len(result.Violations))
	for _, v := range result.Violations {
		rules = append(rules, v.Rule)
	}
	assert.ElementsMatch(t, []string{"zone_not_declared", "admission_zone"}, rules)
}

func TestSDNPortPolicy_NoTenantDenied(t *testing.T) {
	for name, input := range map[string]map[string]interface{}{
		"empty input":  {},
		"empty tenant": {"tenant": "", "zone": "storage", "zones": sdnZones()},
	} {
		t.Run(name, func(t *testing.T) {
			result := evalSDNPort(t, input)
			assert.False(t, result.Allowed)
			require.Len(t, result.Violations, 1)
			assert.Equal(t, "tenant_missing", result.Violations[0].Rule)
		})
	}
}
