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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
)

const confidentialVMViolation = "Confidential VM (SEV/TDX) is required but not enabled"

// evaluateVMPolicy evaluates the embedded vm policy on a real engine with
// require_confidential_vm set and returns the violation messages. The input
// always carries a VM identity; in and data add to it.
func evaluateVMPolicy(t *testing.T, in, data map[string]interface{}) []string {
	t.Helper()
	engine := NewOPAEngine()
	require.NoError(t, engine.Initialize(context.Background(), &config.PolicyConfig{
		Engine:        config.PolicyEngineOPA,
		DefaultAction: config.DefaultActionDeny,
	}))
	t.Cleanup(func() { require.NoError(t, engine.Close()) })

	input := map[string]interface{}{"vm_id": "vm-1", "vm_name": "guest"}
	for k, v := range in {
		input[k] = v
	}
	policyData := map[string]interface{}{"require_confidential_vm": true}
	for k, v := range data {
		policyData[k] = v
	}
	result, err := engine.EvaluateWithData(context.Background(), "vm", input, policyData)
	require.NoError(t, err)
	messages := make([]string, 0, len(result.Violations))
	for _, v := range result.Violations {
		messages = append(messages, v.Message)
	}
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
