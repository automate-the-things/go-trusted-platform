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

package container

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
)

// newSharedEngine is the platform's OPA engine: the embedded set, which holds
// the builtin container policies.
func newSharedEngine(t *testing.T) *opa.OPAEngine {
	t.Helper()
	engine := opa.NewOPAEngine()
	if err := engine.Initialize(context.Background(), &config.PolicyConfig{Engine: config.PolicyEngineOPA}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	return engine
}

// customModule is a directory module in the shared engine's shape: it denies
// the "blocked" namespace and warns on the "noisy" one.
const customModule = `package container.custom.namespaces
import rego.v1

default allow := false

allow if count(deny) == 0

deny contains "namespace blocked" if input.namespace == "blocked"

warn contains "namespace noisy" if input.namespace == "noisy"

violations contains {"rule": "deny", "message": m, "severity": "error"} if some m in deny

violations contains {"rule": "warn", "message": m, "severity": "warning"} if some m in warn
`

// TestContainerPolicyEvaluator_CustomDirectory_OnSharedEngine: a directory
// module loads into the shared engine under a container_custom_ name, its deny
// and warn map to Denied and Warnings, and Close unloads it.
func TestContainerPolicyEvaluator_CustomDirectory_OnSharedEngine(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "team.a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "team.a", "ns.rego"), []byte(customModule), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := newSharedEngine(t)
	evaluator, err := NewContainerPolicyEvaluator(PolicyConfig{CustomPolicyDir: dir}, engine)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := evaluator.LoadPolicies(ctx); err != nil {
		t.Fatalf("LoadPolicies: %v", err)
	}
	const name = "container_custom_team_a_ns"
	if _, err := engine.GetPolicy(name); err != nil {
		t.Fatalf("GetPolicy(%s): %v", name, err)
	}

	decision, err := evaluator.Evaluate(ctx, OPAPolicyInput{Namespace: "blocked"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allow || len(decision.Denied) != 1 || decision.Denied[0] != name+": namespace blocked" {
		t.Errorf("blocked: got %+v, want one denial from %s", decision, name)
	}

	decision, err = evaluator.Evaluate(ctx, OPAPolicyInput{Namespace: "noisy"})
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Allow || len(decision.Warnings) != 1 || decision.Warnings[0] != name+": namespace noisy" {
		t.Errorf("noisy: got %+v, want allowed with one warning", decision)
	}

	if err := evaluator.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.GetPolicy(name); err == nil {
		t.Errorf("Close left %s in the shared engine", name)
	}
}

// TestContainerPolicyEvaluator_CustomWithoutAllow_Denies: a directory module
// in the container engine's old deny-only shape defines no allow, so the
// shared engine's default action denies: it fails closed.
func TestContainerPolicyEvaluator_CustomWithoutAllow_Denies(t *testing.T) {
	dir := t.TempDir()
	old := "package container.custom.old\nimport rego.v1\ndeny contains \"never\" if false\n"
	if err := os.WriteFile(filepath.Join(dir, "old.rego"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	evaluator, err := NewContainerPolicyEvaluator(PolicyConfig{CustomPolicyDir: dir}, newSharedEngine(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := evaluator.LoadPolicies(ctx); err != nil {
		t.Fatal(err)
	}
	decision, err := evaluator.Evaluate(ctx, OPAPolicyInput{})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allow || len(decision.Denied) != 1 || !strings.HasPrefix(decision.Denied[0], "container_custom_old: ") {
		t.Errorf("got %+v, want one denial from container_custom_old", decision)
	}
}

// TestContainerPolicyEvaluator_InvalidCustom_Refused: a directory module that
// does not compile is refused and the evaluator loads nothing.
func TestContainerPolicyEvaluator_InvalidCustom_Refused(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.rego"), []byte("not rego!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	evaluator, err := NewContainerPolicyEvaluator(PolicyConfig{CustomPolicyDir: dir}, newSharedEngine(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := evaluator.LoadPolicies(context.Background()); !errors.Is(err, ErrPolicyLoadFailed) {
		t.Fatalf("LoadPolicies: got %v, want ErrPolicyLoadFailed", err)
	}
}

// A load that fails part-way leaves none of its modules loaded: module A
// loads, B fails, and A is neither evaluated nor left behind by Close.
func TestContainerPolicyEvaluator_LoadPolicies_AllOrNone(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "ns.rego"), []byte(customModule), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b", "bad.rego"), []byte("not rego!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := newSharedEngine(t)
	evaluator, err := NewContainerPolicyEvaluator(PolicyConfig{CustomPolicyDir: dir}, engine)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := evaluator.LoadPolicies(ctx); !errors.Is(err, ErrPolicyLoadFailed) {
		t.Fatalf("LoadPolicies: got %v, want ErrPolicyLoadFailed", err)
	}
	const name = "container_custom_a_ns"
	if _, err := engine.GetPolicy(name); err == nil {
		t.Fatalf("a failed load left %s in the shared engine", name)
	}
	decision, err := evaluator.Evaluate(ctx, OPAPolicyInput{Namespace: "blocked"})
	if err == nil && slices.Contains(decision.Denied, name+": namespace blocked") {
		t.Errorf("a failed load's module was evaluated: %+v", decision)
	}
	if err := evaluator.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.GetPolicy(name); err == nil {
		t.Errorf("Close left %s in the shared engine", name)
	}
}

// A reload that fails keeps the earlier set in force: custom a is loaded,
// then a reload with a unchanged and a broken b fails, and a still denies.
func TestContainerPolicyEvaluator_LoadPolicies_FailedReloadKeepsEarlierSet(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "ns.rego"), []byte(customModule), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := newSharedEngine(t)
	evaluator, err := NewContainerPolicyEvaluator(PolicyConfig{CustomPolicyDir: dir}, engine)
	if err != nil {
		t.Fatal(err)
	}
	defer evaluator.Close()
	ctx := context.Background()
	if err := evaluator.LoadPolicies(ctx); err != nil {
		t.Fatalf("first LoadPolicies: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "b", "bad.rego"), []byte("not rego!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := evaluator.LoadPolicies(ctx); !errors.Is(err, ErrPolicyLoadFailed) {
		t.Fatalf("reload: got %v, want ErrPolicyLoadFailed", err)
	}

	const name = "container_custom_a_ns"
	if _, err := engine.GetPolicy(name); err != nil {
		t.Fatalf("a failed reload removed %s from the shared engine: %v", name, err)
	}
	decision, err := evaluator.Evaluate(ctx, OPAPolicyInput{Namespace: "blocked"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allow || !slices.Contains(decision.Denied, name+": namespace blocked") {
		t.Errorf("after a failed reload: got %+v, want a denial from %s", decision, name)
	}
}

// TestContainerPolicyEvaluator_DangerousCapabilities_Denied: two dangerous
// capabilities give one denial each; the container engine's helper rule
// conflicted on two, the module was skipped and the container allowed.
func TestContainerPolicyEvaluator_DangerousCapabilities_Denied(t *testing.T) {
	evaluator, err := NewContainerPolicyEvaluator(PolicyConfig{EnableBuiltinPolicies: true}, newSharedEngine(t))
	if err != nil {
		t.Fatal(err)
	}
	input := OPAPolicyInput{Container: ContainerPolicySpec{
		Capabilities: CapabilityConfig{Add: []string{"NET_ADMIN", "SYS_ADMIN"}},
		Resources:    ResourceLimitsInfo{MemoryLimit: 1 << 30, CPULimit: 1, HasMemoryLimit: true, HasCPULimit: true},
	}}
	decision, err := evaluator.Evaluate(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allow || len(decision.Denied) != 2 {
		t.Errorf("got %+v, want two capability denials", decision)
	}
}

func TestPolicyDecisionMode_IsValid(t *testing.T) {
	tests := []struct {
		name     string
		mode     PolicyDecisionMode
		expected bool
	}{
		{
			name:     "enforce mode is valid",
			mode:     PolicyModeEnforce,
			expected: true,
		},
		{
			name:     "audit mode is valid",
			mode:     PolicyModeAudit,
			expected: true,
		},
		{
			name:     "disabled mode is valid",
			mode:     PolicyModeDisabled,
			expected: true,
		},
		{
			name:     "empty mode is invalid",
			mode:     "",
			expected: false,
		},
		{
			name:     "unknown mode is invalid",
			mode:     PolicyDecisionMode("unknown"),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.mode.IsValid()
			if result != tt.expected {
				t.Errorf("IsValid() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestPolicyDecisionMode_String(t *testing.T) {
	tests := []struct {
		name     string
		mode     PolicyDecisionMode
		expected string
	}{
		{
			name:     "enforce mode string",
			mode:     PolicyModeEnforce,
			expected: "enforce",
		},
		{
			name:     "audit mode string",
			mode:     PolicyModeAudit,
			expected: "audit",
		},
		{
			name:     "disabled mode string",
			mode:     PolicyModeDisabled,
			expected: "disabled",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.mode.String()
			if result != tt.expected {
				t.Errorf("String() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestPolicyConfig_Validate(t *testing.T) {
	tests := []struct {
		name        string
		config      PolicyConfig
		expectError bool
	}{
		{
			name:        "empty config is valid",
			config:      PolicyConfig{},
			expectError: false,
		},
		{
			name: "valid config with enforce mode",
			config: PolicyConfig{
				EnableBuiltinPolicies: true,
				DecisionMode:          PolicyModeEnforce,
			},
			expectError: false,
		},
		{
			name: "valid config with audit mode",
			config: PolicyConfig{
				EnableBuiltinPolicies: true,
				DecisionMode:          PolicyModeAudit,
			},
			expectError: false,
		},
		{
			name: "valid config with disabled mode",
			config: PolicyConfig{
				DecisionMode: PolicyModeDisabled,
			},
			expectError: false,
		},
		{
			name: "valid config with custom policy dir",
			config: PolicyConfig{
				EnableBuiltinPolicies: true,
				CustomPolicyDir:       "/etc/platformd/policies",
			},
			expectError: false,
		},
		{
			name: "valid config with bundle URL",
			config: PolicyConfig{
				PolicyBundleURL: "https://example.com/policies.rego",
			},
			expectError: false,
		},
		{
			name: "invalid decision mode",
			config: PolicyConfig{
				DecisionMode: PolicyDecisionMode("invalid"),
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if tt.expectError && err == nil {
				t.Error("expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestPolicyConfig_GetDecisionMode(t *testing.T) {
	tests := []struct {
		name     string
		config   PolicyConfig
		expected PolicyDecisionMode
	}{
		{
			name:     "empty mode defaults to enforce",
			config:   PolicyConfig{},
			expected: PolicyModeEnforce,
		},
		{
			name: "explicit enforce mode",
			config: PolicyConfig{
				DecisionMode: PolicyModeEnforce,
			},
			expected: PolicyModeEnforce,
		},
		{
			name: "audit mode",
			config: PolicyConfig{
				DecisionMode: PolicyModeAudit,
			},
			expected: PolicyModeAudit,
		},
		{
			name: "disabled mode",
			config: PolicyConfig{
				DecisionMode: PolicyModeDisabled,
			},
			expected: PolicyModeDisabled,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.config.GetDecisionMode()
			if result != tt.expected {
				t.Errorf("GetDecisionMode() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestNewContainerPolicyEvaluator(t *testing.T) {
	tests := []struct {
		name        string
		config      PolicyConfig
		expectError bool
	}{
		{
			name:        "default config succeeds",
			config:      PolicyConfig{},
			expectError: false,
		},
		{
			name: "config with builtin policies",
			config: PolicyConfig{
				EnableBuiltinPolicies: true,
			},
			expectError: false,
		},
		{
			name: "invalid config fails",
			config: PolicyConfig{
				DecisionMode: PolicyDecisionMode("invalid"),
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			evaluator, err := NewContainerPolicyEvaluator(tt.config, newSharedEngine(t))
			if tt.expectError && err == nil {
				t.Error("expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if evaluator != nil {
				evaluator.Close()
			}
		})
	}
}

func TestContainerPolicyEvaluator_Evaluate_DisabledMode(t *testing.T) {
	config := PolicyConfig{
		DecisionMode: PolicyModeDisabled,
	}

	evaluator, err := NewContainerPolicyEvaluator(config, newSharedEngine(t))
	if err != nil {
		t.Fatalf("failed to create evaluator: %v", err)
	}
	defer evaluator.Close()

	input := OPAPolicyInput{
		Container: ContainerPolicySpec{
			Name:       "test-container",
			Privileged: true,
		},
	}

	ctx := context.Background()
	decision, err := evaluator.Evaluate(ctx, input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !decision.Allow {
		t.Error("expected Allow to be true in disabled mode")
	}
}

func TestContainerPolicyEvaluator_ShouldBlock(t *testing.T) {
	tests := []struct {
		name        string
		mode        PolicyDecisionMode
		decision    OPAPolicyDecision
		shouldBlock bool
	}{
		{
			name: "enforce mode blocks denied",
			mode: PolicyModeEnforce,
			decision: OPAPolicyDecision{
				Allow:  false,
				Denied: []string{"test denial"},
			},
			shouldBlock: true,
		},
		{
			name: "enforce mode allows permitted",
			mode: PolicyModeEnforce,
			decision: OPAPolicyDecision{
				Allow: true,
			},
			shouldBlock: false,
		},
		{
			name: "audit mode does not block",
			mode: PolicyModeAudit,
			decision: OPAPolicyDecision{
				Allow:  false,
				Denied: []string{"test denial"},
			},
			shouldBlock: false,
		},
		{
			name: "disabled mode does not block",
			mode: PolicyModeDisabled,
			decision: OPAPolicyDecision{
				Allow:  false,
				Denied: []string{"test denial"},
			},
			shouldBlock: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := PolicyConfig{
				DecisionMode: tt.mode,
			}

			evaluator, err := NewContainerPolicyEvaluator(config, newSharedEngine(t))
			if err != nil {
				t.Fatalf("failed to create evaluator: %v", err)
			}
			defer evaluator.Close()

			result := evaluator.ShouldBlock(&tt.decision)
			if result != tt.shouldBlock {
				t.Errorf("ShouldBlock() = %v, expected %v", result, tt.shouldBlock)
			}
		})
	}
}

func TestContainerPolicyEvaluator_LoadAndEvaluate(t *testing.T) {
	config := PolicyConfig{
		EnableBuiltinPolicies: true,
		DecisionMode:          PolicyModeEnforce,
	}

	evaluator, err := NewContainerPolicyEvaluator(config, newSharedEngine(t))
	if err != nil {
		t.Fatalf("failed to create evaluator: %v", err)
	}
	defer evaluator.Close()

	ctx := context.Background()

	// Load policies
	err = evaluator.LoadPolicies(ctx)
	if err != nil {
		t.Fatalf("failed to load policies: %v", err)
	}

	// Test with valid input (has resource limits)
	input := OPAPolicyInput{
		Container: ContainerPolicySpec{
			Name:       "test-container",
			Privileged: false,
			Resources: ResourceLimitsInfo{
				MemoryLimit:    1073741824, // 1GB
				CPULimit:       1.0,
				HasMemoryLimit: true,
				HasCPULimit:    true,
			},
		},
		Image: OPAImageInfo{
			Registry:   "docker.io",
			Repository: "library/alpine",
			Tag:        "latest",
		},
	}

	decision, err := evaluator.Evaluate(ctx, input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !decision.Allow {
		t.Errorf("expected Allow to be true, got denials: %v", decision.Denied)
	}
}

func TestContainerPolicyEvaluator_PrivilegedDenial(t *testing.T) {
	config := PolicyConfig{
		EnableBuiltinPolicies: true,
		DecisionMode:          PolicyModeEnforce,
	}

	evaluator, err := NewContainerPolicyEvaluator(config, newSharedEngine(t))
	if err != nil {
		t.Fatalf("failed to create evaluator: %v", err)
	}
	defer evaluator.Close()

	ctx := context.Background()

	err = evaluator.LoadPolicies(ctx)
	if err != nil {
		t.Fatalf("failed to load policies: %v", err)
	}

	// Test privileged container without approval
	input := OPAPolicyInput{
		Container: ContainerPolicySpec{
			Name:            "test-container",
			Privileged:      true,
			AllowPrivileged: false,
			Resources: ResourceLimitsInfo{
				MemoryLimit:    1073741824,
				CPULimit:       1.0,
				HasMemoryLimit: true,
				HasCPULimit:    true,
			},
		},
		Image: OPAImageInfo{
			Registry:   "docker.io",
			Repository: "library/alpine",
			Tag:        "latest",
		},
	}

	decision, err := evaluator.Evaluate(ctx, input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision.Allow {
		t.Error("expected Allow to be false for privileged container without approval")
	}

	if len(decision.Denied) == 0 {
		t.Error("expected denial reasons")
	}
}

func TestContainerPolicyEvaluator_ResourceLimitsDenial(t *testing.T) {
	config := PolicyConfig{
		EnableBuiltinPolicies: true,
		DecisionMode:          PolicyModeEnforce,
	}

	evaluator, err := NewContainerPolicyEvaluator(config, newSharedEngine(t))
	if err != nil {
		t.Fatalf("failed to create evaluator: %v", err)
	}
	defer evaluator.Close()

	ctx := context.Background()

	err = evaluator.LoadPolicies(ctx)
	if err != nil {
		t.Fatalf("failed to load policies: %v", err)
	}

	// Test container without resource limits
	input := OPAPolicyInput{
		Container: ContainerPolicySpec{
			Name: "test-container",
			Resources: ResourceLimitsInfo{
				HasMemoryLimit: false,
				HasCPULimit:    false,
			},
		},
		Image: OPAImageInfo{
			Registry:   "docker.io",
			Repository: "library/alpine",
			Tag:        "latest",
		},
	}

	decision, err := evaluator.Evaluate(ctx, input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision.Allow {
		t.Error("expected Allow to be false for container without resource limits")
	}

	if len(decision.Denied) == 0 {
		t.Error("expected denial reasons for missing resource limits")
	}
}

func TestContainerPolicyEvaluator_Close(t *testing.T) {
	config := PolicyConfig{}

	evaluator, err := NewContainerPolicyEvaluator(config, newSharedEngine(t))
	if err != nil {
		t.Fatalf("failed to create evaluator: %v", err)
	}

	// Close should succeed
	err = evaluator.Close()
	if err != nil {
		t.Errorf("unexpected error on close: %v", err)
	}

	// Double close should be safe
	err = evaluator.Close()
	if err != nil {
		t.Errorf("unexpected error on second close: %v", err)
	}

	// Operations after close should fail
	ctx := context.Background()
	_, err = evaluator.Evaluate(ctx, OPAPolicyInput{})
	if err == nil {
		t.Error("expected error when evaluating after close")
	}
}

func TestContainerPolicyEvaluator_GetConfig(t *testing.T) {
	config := PolicyConfig{
		EnableBuiltinPolicies: true,
		CustomPolicyDir:       "/test/dir",
		DecisionMode:          PolicyModeAudit,
	}

	evaluator, err := NewContainerPolicyEvaluator(config, newSharedEngine(t))
	if err != nil {
		t.Fatalf("failed to create evaluator: %v", err)
	}
	defer evaluator.Close()

	result := evaluator.GetConfig()
	if result.EnableBuiltinPolicies != config.EnableBuiltinPolicies {
		t.Errorf("EnableBuiltinPolicies mismatch: got %v, expected %v",
			result.EnableBuiltinPolicies, config.EnableBuiltinPolicies)
	}
	if result.CustomPolicyDir != config.CustomPolicyDir {
		t.Errorf("CustomPolicyDir mismatch: got %v, expected %v",
			result.CustomPolicyDir, config.CustomPolicyDir)
	}
	if result.DecisionMode != config.DecisionMode {
		t.Errorf("DecisionMode mismatch: got %v, expected %v",
			result.DecisionMode, config.DecisionMode)
	}
}

func TestOPAPolicyDecision_ToLegacyDecision(t *testing.T) {
	decision := OPAPolicyDecision{
		Allow:    false,
		Denied:   []string{"reason1", "reason2"},
		Warnings: []string{"warning1"},
	}

	input := &PolicyInput{
		Container: &OrchestratorContainerSpec{Name: "test"},
	}

	legacy := decision.ToLegacyDecision("test-policy", input)

	if legacy.Allowed != decision.Allow {
		t.Error("Allowed field mismatch")
	}
	if len(legacy.Reasons) != len(decision.Denied) {
		t.Error("Reasons field mismatch")
	}
	if len(legacy.Warnings) != len(decision.Warnings) {
		t.Error("Warnings field mismatch")
	}
	if legacy.PolicyName != "test-policy" {
		t.Error("PolicyName not set correctly")
	}
	if legacy.Timestamp.IsZero() {
		t.Error("Timestamp not set")
	}
}

func TestContainerPolicyEvaluator_EvaluateLegacy(t *testing.T) {
	config := PolicyConfig{
		EnableBuiltinPolicies: true,
		DecisionMode:          PolicyModeEnforce,
	}

	evaluator, err := NewContainerPolicyEvaluator(config, newSharedEngine(t))
	if err != nil {
		t.Fatalf("failed to create evaluator: %v", err)
	}
	defer evaluator.Close()

	ctx := context.Background()

	err = evaluator.LoadPolicies(ctx)
	if err != nil {
		t.Fatalf("failed to load policies: %v", err)
	}

	input := &PolicyInput{
		Container: &OrchestratorContainerSpec{
			Name:       "test-container",
			Privileged: false,
			Resources: ResourceConfig{
				MemoryLimit: "1G",
				CPULimit:    "1",
			},
		},
		Image: &ImageInfo{
			Registry:   "docker.io",
			Repository: "library/alpine",
			Tag:        "latest",
		},
	}

	decision, err := evaluator.EvaluateLegacy(ctx, "test-policy", input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision == nil {
		t.Fatal("decision is nil")
	}
	if decision.PolicyName != "test-policy" {
		t.Errorf("PolicyName mismatch: got %v, expected test-policy", decision.PolicyName)
	}
}
