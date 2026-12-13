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

package iam

import (
	"context"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdapterValidatePolicyRefusesWhatCreateRefuses: a spec CreatePolicy
// cannot carry is answered invalid with the rule's own error, and the
// backend is never asked to certify it; Create still refuses it.
func TestAdapterValidatePolicyRefusesWhatCreateRefuses(t *testing.T) {
	cases := map[string]struct {
		spec   string
		reason string
	}{
		"subjects": {
			spec:   "spec:\n  rules:\n    - name: r1\n      effect: allow\n      actions: [read]\n      subjects: [{role: admin}]\n",
			reason: `rule "r1" has when, unless or subjects clauses`,
		},
		"when": {
			spec:   "spec:\n  rules:\n    - name: r2\n      effect: allow\n      actions: [read]\n      when: [{attr: x}]\n",
			reason: `rule "r2" has when, unless or subjects clauses`,
		},
		"unless": {
			spec:   "spec:\n  rules:\n    - name: r3\n      effect: deny\n      actions: [read]\n      unless: [{attr: x}]\n",
			reason: `rule "r3" has when, unless or subjects clauses`,
		},
		"unknown effect": {
			spec:   "spec:\n  rules:\n    - name: r4\n      effect: alow\n      actions: [read]\n",
			reason: `rule "r4" has effect "alow"`,
		},
		"null effect": {
			spec:   "spec:\n  rules:\n    - name: r5\n      effect: null\n      actions: [read]\n",
			reason: "rule 1 has an empty effect",
		},
		"empty effect": {
			spec:   "spec:\n  rules:\n    - name: r6\n      effect: \"\"\n      actions: [read]\n",
			reason: "rule 1 has an empty effect",
		},
		"tilde effect": {
			spec:   "spec:\n  rules:\n    - name: r7\n      effect: ~\n      actions: [read]\n",
			reason: "rule 1 has an empty effect",
		},
		"merged empty effect": {
			spec:   "base: &base\n  effect:\nspec:\n  rules:\n    - <<: *base\n      name: r8\n      actions: [read]\n",
			reason: "rule 1 has an empty effect",
		},
		"merged unsupported clause": {
			spec:   "base: &base\n  when: [{attr: x}]\nspec:\n  rules:\n    - <<: *base\n      name: r9\n      effect: allow\n",
			reason: `rule "r9" has when, unless or subjects clauses`,
		},
		"merged unknown field": {
			spec:   "base: &base\n  efect: deny\nspec:\n  rules:\n    - <<: *base\n      name: r10\n",
			reason: `rule 1 has unknown field "efect"`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			client := cov964NewClient()
			client.policies.validRes = &iamsdk.ValidationResult{Valid: true}
			adapter := NewQuicBaaSIAMAdapter(client)

			resp, err := adapter.ValidatePolicy(context.Background(), "tenant-a", tc.spec)
			require.NoError(t, err)
			assert.False(t, resp.Valid)
			require.Len(t, resp.Errors, 1)
			assert.Contains(t, resp.Errors[0], tc.reason)
			assert.Nil(t, client.policies.validated, "the backend is not asked about a spec Create refuses")

			_, err = adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: tc.spec})
			var invalid ErrInvalidPolicySpec
			require.ErrorAs(t, err, &invalid, "the create guard still refuses it")
		})
	}

	t.Run("a representable spec goes to the backend", func(t *testing.T) {
		client := cov964NewClient()
		client.policies.validRes = &iamsdk.ValidationResult{Valid: true}
		resp, err := NewQuicBaaSIAMAdapter(client).ValidatePolicy(context.Background(), "tenant-a",
			"spec:\n  rules:\n    - name: ok\n      effect: allow\n      actions: [read]\n      resources: [doc/*]\n")
		require.NoError(t, err)
		assert.True(t, resp.Valid)
		require.NotNil(t, client.policies.validated)
	})
}

// TestParsePolicyRulesYAMLReuse: a rule written through an alias or a merge
// key is read with its effective fields, as the YAML decoder resolves them,
// and an omitted effect keeps the allow default.
func TestParsePolicyRulesYAMLReuse(t *testing.T) {
	doc := `defaults: &defaults
  effect: deny
  actions: [read]
base: &base
  name: base
  effect: allow
  resources: [doc/*]
spec:
  rules:
    - *base
    - <<: *defaults
      name: merged
      resources: [secret/*]
    - <<: [*defaults, *base]
      name: overridden
      effect: allow
    - name: no-effect
      actions: [list]
`
	rules, err := parsePolicyRulesFromYAML(doc)
	require.NoError(t, err)
	require.Len(t, rules, 4)

	assert.Equal(t, "base", rules[0].Name)
	assert.Equal(t, iamsdk.EffectAllow, rules[0].Effect)
	require.Len(t, rules[0].Resources, 1)
	assert.Equal(t, "doc/*", rules[0].Resources[0].Pattern)

	assert.Equal(t, "merged", rules[1].Name)
	assert.Equal(t, iamsdk.EffectDeny, rules[1].Effect)
	require.Len(t, rules[1].Actions, 1)
	assert.Equal(t, "read", rules[1].Actions[0].Pattern)
	assert.Equal(t, "secret/*", rules[1].Resources[0].Pattern)

	assert.Equal(t, "overridden", rules[2].Name)
	assert.Equal(t, iamsdk.EffectAllow, rules[2].Effect)
	assert.Equal(t, "doc/*", rules[2].Resources[0].Pattern)

	assert.Equal(t, iamsdk.EffectAllow, rules[3].Effect, "an omitted effect is allow")

	t.Run("an alias to a scalar rule is still refused", func(t *testing.T) {
		_, err := parsePolicyRulesFromYAML("x: &x read\nspec:\n  rules:\n    - *x\n")
		var invalid ErrInvalidPolicySpec
		require.ErrorAs(t, err, &invalid)
		assert.Contains(t, invalid.Reason, "rule 1 is not a mapping")
	})
}

// TestTestPolicyResponseFromSDKEvaluationTime: the REST policy test
// reports the case's evaluation time, as the daemon's gRPC mapper does.
func TestTestPolicyResponseFromSDKEvaluationTime(t *testing.T) {
	resp, err := testPolicyResponseFromSDK(&iamsdk.TestPolicyResponse{Results: []iamsdk.TestCaseResult{{
		ActualResult: iamsdk.EffectAllow, MatchedRule: "allow-read", EvaluationTimeNs: 4321,
	}}})
	require.NoError(t, err)
	assert.True(t, resp.Allowed)
	assert.Equal(t, "allow-read", resp.MatchedRule)
	assert.Equal(t, int64(4321), resp.EvaluationTimeNs)
}
