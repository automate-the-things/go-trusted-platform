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

// containerDecision is one container policy's answer, split as the container
// evaluator splits it.
type containerDecision struct {
	allowed bool
	deny    []string
	warn    []string
}

func evalContainerPolicy(t *testing.T, name string, input map[string]interface{}) containerDecision {
	t.Helper()
	engine := NewOPAEngine()
	require.NoError(t, engine.Initialize(context.Background(), &config.PolicyConfig{Engine: config.PolicyEngineOPA}))
	t.Cleanup(func() { _ = engine.Close() })

	result, err := engine.Evaluate(context.Background(), name, input)
	require.NoError(t, err)
	out := containerDecision{allowed: result.Allowed}
	for _, v := range result.Violations {
		switch v.Rule {
		case "deny":
			assert.Equal(t, SeverityError, v.Severity)
			out.deny = append(out.deny, v.Message)
		case "warn":
			assert.Equal(t, SeverityWarning, v.Severity)
			out.warn = append(out.warn, v.Message)
		default:
			t.Errorf("%s: violation with rule %q", name, v.Rule)
		}
	}
	return out
}

func limits(memory int64, cpu float64) map[string]interface{} {
	return map[string]interface{}{
		"has_memory_limit": true, "memory_limit": memory,
		"has_cpu_limit": true, "cpu_limit": cpu,
	}
}

// TestContainerPolicies_ImageSignature: image admission on the shared engine.
func TestContainerPolicies_ImageSignature(t *testing.T) {
	const name = "container_image_signature"

	got := evalContainerPolicy(t, name, map[string]interface{}{
		"device_profile": map[string]interface{}{"require_signed_images": true},
		"image":          map[string]interface{}{"signature": map[string]interface{}{"verified": true}},
	})
	assert.Equal(t, containerDecision{allowed: true}, got, "verified signature")

	got = evalContainerPolicy(t, name, map[string]interface{}{
		"device_profile": map[string]interface{}{"require_signed_images": true},
	})
	assert.Equal(t, containerDecision{deny: []string{"container image must be signed and verified"}}, got, "required, unsigned")

	got = evalContainerPolicy(t, name, map[string]interface{}{
		"image": map[string]interface{}{"signature": map[string]interface{}{"verified": false}},
	})
	assert.Equal(t, containerDecision{deny: []string{"container image signature verification failed"}}, got, "failed verification")

	got = evalContainerPolicy(t, name, map[string]interface{}{
		"image": map[string]interface{}{"signature": nil},
	})
	assert.Equal(t, containerDecision{allowed: true, warn: []string{"container image is not signed"}}, got, "unsigned, not required")

	got = evalContainerPolicy(t, name, map[string]interface{}{})
	assert.Equal(t, containerDecision{allowed: true}, got, "empty input: no rule fires")
}

// TestContainerPolicies_Privileged: workload compliance, privilege.
func TestContainerPolicies_Privileged(t *testing.T) {
	const name = "container_privileged"

	got := evalContainerPolicy(t, name, map[string]interface{}{
		"container": map[string]interface{}{"privileged": false},
	})
	assert.Equal(t, containerDecision{allowed: true}, got, "unprivileged")

	got = evalContainerPolicy(t, name, map[string]interface{}{
		"container": map[string]interface{}{"privileged": true},
	})
	assert.Equal(t, containerDecision{deny: []string{"privileged containers not allowed without explicit approval"}}, got, "unapproved")

	got = evalContainerPolicy(t, name, map[string]interface{}{
		"container": map[string]interface{}{"privileged": true, "allow_privileged": true},
	})
	assert.Equal(t, containerDecision{allowed: true, warn: []string{"container is running in privileged mode"}}, got, "approved")

	got = evalContainerPolicy(t, name, map[string]interface{}{
		"container":      map[string]interface{}{"privileged": true, "allow_privileged": true},
		"device_profile": map[string]interface{}{"allow_privileged": false},
	})
	assert.False(t, got.allowed, "profile disables privilege")
	assert.Equal(t, []string{"privileged containers are disabled by device profile"}, got.deny)

	got = evalContainerPolicy(t, name, map[string]interface{}{
		"container": map[string]interface{}{"capabilities": map[string]interface{}{"add": []interface{}{"NET_RAW", "SYS_ADMIN", "CHOWN"}}},
	})
	assert.False(t, got.allowed, "dangerous capabilities")
	assert.ElementsMatch(t, []string{
		"dangerous capability NET_RAW requires explicit approval",
		"dangerous capability SYS_ADMIN requires explicit approval",
	}, got.deny)

	got = evalContainerPolicy(t, name, map[string]interface{}{})
	assert.Equal(t, containerDecision{allowed: true}, got, "empty input: no rule fires")
}

// TestContainerPolicies_ResourceLimits: workload compliance, resources.
func TestContainerPolicies_ResourceLimits(t *testing.T) {
	const name = "container_resource_limits"

	got := evalContainerPolicy(t, name, map[string]interface{}{
		"container": map[string]interface{}{"resources": limits(1<<30, 1)},
	})
	assert.Equal(t, containerDecision{allowed: true}, got, "within limits")

	missing := []string{"container must have a memory limit configured", "container must have a CPU limit configured"}
	got = evalContainerPolicy(t, name, map[string]interface{}{
		"container": map[string]interface{}{"resources": map[string]interface{}{}},
	})
	assert.False(t, got.allowed, "no limits")
	assert.ElementsMatch(t, missing, got.deny)

	got = evalContainerPolicy(t, name, map[string]interface{}{
		"container":      map[string]interface{}{"resources": limits(256<<20, 2)},
		"device_profile": map[string]interface{}{"max_memory_limit": 128 << 20, "max_cpu_limit": 1},
	})
	assert.False(t, got.allowed, "over the profile maximum")
	assert.ElementsMatch(t, []string{
		"memory limit 268435456 bytes exceeds maximum 134217728 bytes",
		// %v: JSON carries 2.0 as 2, which %.2f printed as %!f(int=02).
		"CPU limit 2 cores exceeds maximum 1 cores",
	}, got.deny)

	got = evalContainerPolicy(t, name, map[string]interface{}{
		"container":      map[string]interface{}{"resources": limits(16<<30, 8)},
		"device_profile": nil,
	})
	assert.False(t, got.allowed, "over the default maximum")
	assert.Len(t, got.deny, 2)

	resources := limits(32<<20, 1)
	resources["pids_limit"] = 20000
	got = evalContainerPolicy(t, name, map[string]interface{}{
		"container": map[string]interface{}{"resources": resources},
	})
	assert.True(t, got.allowed, "warnings only")
	assert.ElementsMatch(t, []string{
		"pids limit 20000 is unusually high",
		"memory limit is below 64MB which may cause out-of-memory issues",
	}, got.warn)

	got = evalContainerPolicy(t, name, map[string]interface{}{})
	assert.False(t, got.allowed, "empty input is denied: no limits")
	assert.ElementsMatch(t, missing, got.deny)
}
