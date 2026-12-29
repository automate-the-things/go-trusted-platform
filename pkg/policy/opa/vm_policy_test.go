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
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
)

const confidentialVMViolation = "Confidential VM (SEV/TDX) is required but not enabled"

// newVMPolicyEngine returns an initialized engine on the embedded policies.
func newVMPolicyEngine(t *testing.T) *OPAEngine {
	t.Helper()
	engine := NewOPAEngine()
	require.NoError(t, engine.Initialize(context.Background(), &config.PolicyConfig{
		Engine:        config.PolicyEngineOPA,
		DefaultAction: config.DefaultActionDeny,
	}))
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	return engine
}

// vmPolicyViolations evaluates the embedded vm policy with
// require_confidential_vm set and returns the violation messages. The input
// always carries a VM identity; in and data add to it.
func vmPolicyViolations(engine *OPAEngine, in, data map[string]interface{}) ([]string, error) {
	input := map[string]interface{}{"vm_id": "vm-1", "vm_name": "guest"}
	for k, v := range in {
		input[k] = v
	}
	policyData := map[string]interface{}{"require_confidential_vm": true}
	for k, v := range data {
		policyData[k] = v
	}
	result, err := engine.EvaluateWithData(context.Background(), "vm", input, policyData)
	if err != nil {
		return nil, err
	}
	messages := make([]string, 0, len(result.Violations))
	for _, v := range result.Violations {
		messages = append(messages, v.Message)
	}
	return messages, nil
}

// evaluateVMPolicy is vmPolicyViolations on an engine of its own.
func evaluateVMPolicy(t *testing.T, in, data map[string]interface{}) []string {
	t.Helper()
	messages, err := vmPolicyViolations(newVMPolicyEngine(t), in, data)
	require.NoError(t, err)
	return messages
}

func TestVMPolicy_ConfidentialFromAppraisedClass(t *testing.T) {
	for _, class := range []string{"sev-snp", "tdx"} {
		t.Run(class, func(t *testing.T) {
			assert.Empty(t, evaluateVMPolicy(t,
				map[string]interface{}{"appraised_platform_class": class},
				map[string]interface{}{"confidential_platform_classes": []interface{}{"sev-snp", "tdx"}}))
		})
	}
}

func TestVMPolicy_OwnStatementIsNotConfidential(t *testing.T) {
	cases := map[string]map[string]interface{}{
		"tdx flag":       {"tdx_enabled": true},
		"sev flag":       {"sev_enabled": true},
		"platform class": {"platform_class": "tdx"},
		"nothing stated": {},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, []string{confidentialVMViolation}, evaluateVMPolicy(t, in,
				map[string]interface{}{"confidential_platform_classes": []interface{}{"sev-snp", "tdx"}}))
		})
	}
}

func TestVMPolicy_UnlistedClassIsNotConfidential(t *testing.T) {
	cases := map[string]struct {
		class interface{}
		data  map[string]interface{}
	}{
		"class outside the data set": {"tpm", map[string]interface{}{"confidential_platform_classes": []interface{}{"sev-snp", "tdx"}}},
		"empty class":                {"", map[string]interface{}{"confidential_platform_classes": []interface{}{"sev-snp", "tdx"}}},
		"empty data set":             {"tdx", map[string]interface{}{"confidential_platform_classes": []interface{}{}}},
		"absent data set":            {"tdx", nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			// The guest's own flag must not make up for the missing class.
			assert.Equal(t, []string{confidentialVMViolation}, evaluateVMPolicy(t,
				map[string]interface{}{"appraised_platform_class": c.class, "tdx_enabled": true}, c.data))
		})
	}
}

// The list alone decides: the policy knows no class name, so a class taken out
// of the list stops counting and a new class counts by its entry.
func TestVMPolicy_ListDecidesTheClass(t *testing.T) {
	cases := map[string]struct {
		class string
		list  []interface{}
		want  []string
	}{
		"tdx listed":           {"tdx", []interface{}{"tdx"}, []string{}},
		"tdx taken out":        {"tdx", []interface{}{"sev-snp"}, []string{confidentialVMViolation}},
		"new class listed":     {"new-class", []interface{}{"sev-snp", "new-class"}, []string{}},
		"new class not listed": {"new-class", []interface{}{"sev-snp", "tdx"}, []string{confidentialVMViolation}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, c.want, evaluateVMPolicy(t,
				map[string]interface{}{"appraised_platform_class": c.class},
				map[string]interface{}{"confidential_platform_classes": c.list}))
		})
	}
}

// One engine serves evaluations with different class lists: each must see the
// list it was given, and no list when it was given none.
func TestVMPolicy_ClassListBelongsToItsEvaluation(t *testing.T) {
	appraised := map[string]interface{}{"appraised_platform_class": "tdx"}
	listed := map[string]interface{}{"confidential_platform_classes": []interface{}{"tdx"}}
	empty := map[string]interface{}{"confidential_platform_classes": []interface{}{}}

	t.Run("a list does not outlive its evaluation", func(t *testing.T) {
		engine := newVMPolicyEngine(t)
		messages, err := vmPolicyViolations(engine, appraised, listed)
		require.NoError(t, err)
		assert.Empty(t, messages)

		messages, err = vmPolicyViolations(engine, appraised, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{confidentialVMViolation}, messages)
	})

	t.Run("concurrent evaluations", func(t *testing.T) {
		const workers, rounds = 8, 100
		engine := newVMPolicyEngine(t)
		var wg sync.WaitGroup
		for w := range workers {
			data, want := listed, []string{}
			if w%2 == 0 {
				data, want = empty, []string{confidentialVMViolation}
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range rounds {
					messages, err := vmPolicyViolations(engine, appraised, data)
					if !assert.NoError(t, err) || !assert.Equal(t, want, messages) {
						return
					}
				}
			}()
		}
		wg.Wait()
	})
}
