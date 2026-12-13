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
	"fmt"
	"strings"
	"testing"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// TestAdapterValidatePolicyDelegatesWhatCreateRefuses: a spec CreatePolicy
// cannot carry is refused by Create with the rule's own error, while
// Validate hands the original document to IAM and answers with its verdict.
func TestAdapterValidatePolicyDelegatesWhatCreateRefuses(t *testing.T) {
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

			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: tc.spec})
			var invalid ErrInvalidPolicySpec
			require.ErrorAs(t, err, &invalid, "the create guard refuses it")
			assert.Contains(t, invalid.Reason, tc.reason)

			// Validate is IAM's verdict on the original document: the
			// flat conversion's checks are Create's, not Validate's.
			resp, err := adapter.ValidatePolicy(context.Background(), "tenant-a", tc.spec)
			require.NoError(t, err)
			assert.True(t, resp.Valid, "the backend's verdict is the answer")
			require.NotNil(t, client.policies.validated, "the backend sees the document")
			assert.Equal(t, tc.spec, string(client.policies.validated.SpecYAML))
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

// TestParsePolicyRulesRefusesAliasKeys: an alias used as a rule key names
// its anchor in the node but decodes to the anchored text, so the field
// checks and the decoder could read different fields. Such a key is
// refused before any field is checked; an aliased empty effect never
// reaches the allow default.
func TestParsePolicyRulesRefusesAliasKeys(t *testing.T) {
	for name, doc := range map[string]string{
		"aliased effect key at the rule":  "k: &priority effect\nspec:\n  rules:\n    - name: r\n      *priority : \"\"\n      actions: [read]\n",
		"aliased key in a merged mapping": "k: &actions effect\nbase: &base\n  *actions : \"\"\nspec:\n  rules:\n    - <<: *base\n      name: r\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parsePolicyRulesFromYAML(doc)
			var invalid ErrInvalidPolicySpec
			require.ErrorAs(t, err, &invalid)
			assert.Contains(t, invalid.Reason, "rule 1 has a key that is not a plain scalar")
		})
	}
}

// TestParsePolicyRulesBoundsMergeWork: merge keys that reference the same
// mappings many times at every level are resolved once each (the document
// parses), and a document whose expansion still exceeds the work bound is
// refused rather than expanded.
func TestParsePolicyRulesBoundsMergeWork(t *testing.T) {
	// Each level merges the previous level ten times: unmemoised, the
	// expansion visits 10^12 mappings.
	var b strings.Builder
	b.WriteString("l0: &l0\n  actions: [read]\n")
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&b, "l%d: &l%d\n  <<: [", i, i)
		for j := 0; j < 10; j++ {
			if j > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "*l%d", i-1)
		}
		b.WriteString("]\n")
	}
	b.WriteString("spec:\n  rules:\n    - <<: *l12\n      name: r\n      effect: deny\n")
	done := make(chan error, 1)
	go func() {
		_, err := parsePolicyRulesFromYAML(b.String())
		done <- err
	}()
	select {
	case <-done:
		// Refused or parsed, the expansion finished within its bound.
	case <-time.After(5 * time.Second):
		t.Fatal("merge expansion is not bounded")
	}

	r := newRuleFieldResolver()
	r.work = maxRuleMergeWork
	var n yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("a: 1\n"), &n))
	_, err := r.resolve(n.Content[0], 0)
	assert.ErrorIs(t, err, errRuleMergeTooLarge{})
}


// TestParsePolicyRulesMergeKeyAsDecoderReadsIt: a key tagged !!merge whose
// text is not "<<" is an ordinary key to the decoder, so the field checks
// must not merge its value: the rule's effect would be checked as deny and
// decoded as the omitted allow default.
func TestParsePolicyRulesMergeKeyAsDecoderReadsIt(t *testing.T) {
	_, err := parsePolicyRulesFromYAML("spec:\n  rules:\n    - name: r\n      !!merge foo: {effect: deny}\n      actions: [read]\n")
	var invalid ErrInvalidPolicySpec
	require.ErrorAs(t, err, &invalid)
	assert.Contains(t, invalid.Reason, `rule 1 has unknown field "foo"`)

	t.Run("an explicitly tagged <<", func(t *testing.T) {
		rules, err := parsePolicyRulesFromYAML("d: &d {effect: deny}\nspec:\n  rules:\n    - name: r\n      !!merge <<: *d\n")
		require.NoError(t, err)
		require.Len(t, rules, 1)
		assert.Equal(t, iamsdk.EffectDeny, rules[0].Effect)
	})
}

// TestParsePolicyRulesBoundsDecodeExpansion: the decoder expands a rule
// value's aliases at every use. That expansion is charged to the
// document's work limit, for one rule and summed across rules, rather
// than left to the decoder's own per-rule alias guard.
func TestParsePolicyRulesBoundsDecodeExpansion(t *testing.T) {
	laughs := func(levels int) string {
		var b strings.Builder
		b.WriteString("l0: &l0 [x, x, x, x, x, x, x, x, x, x]\n")
		for i := 1; i <= levels; i++ {
			fmt.Fprintf(&b, "l%d: &l%d [", i, i)
			for j := 0; j < 10; j++ {
				if j > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "*l%d", i-1)
			}
			b.WriteString("]\n")
		}
		return b.String()
	}
	for name, doc := range map[string]string{
		"one rule":   laughs(4) + "spec:\n  rules:\n    - name: r\n      when: *l4\n",
		// Each rule's expansion (fifty aliases of a hundred values, beside
		// enough values of its own) is within the decoder's own alias
		// guard; together the rules' expansions are not.
		"many rules": "w0: &w0 [" + strings.Repeat("x, ", 99) + "x]\nw1: &w1 [" + strings.Repeat("*w0, ", 49) + "*w0]\n" +
			"spec:\n  rules:\n" + strings.Repeat("    - name: r\n      unless: ["+strings.Repeat("y, ", 79)+"y]\n      when: *w1\n", 25),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parsePolicyRulesFromYAML(doc)
			var invalid ErrInvalidPolicySpec
			require.ErrorAs(t, err, &invalid)
			assert.Contains(t, invalid.Reason, "beyond the work limit")
		})
	}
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

// TestTestPolicyResponseFromSDKDecidesOnActualResult: the REST decision is
// the case's actual effect, never its Passed flag, as over gRPC.
func TestTestPolicyResponseFromSDKDecidesOnActualResult(t *testing.T) {
	for name, tc := range map[string]struct {
		result  iamsdk.TestCaseResult
		allowed bool
	}{
		"a passing deny is denied":   {iamsdk.TestCaseResult{Passed: true, ActualResult: iamsdk.EffectDeny}, false},
		"a failing allow is allowed": {iamsdk.TestCaseResult{Passed: false, ActualResult: iamsdk.EffectAllow}, true},
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := testPolicyResponseFromSDK(&iamsdk.TestPolicyResponse{Results: []iamsdk.TestCaseResult{tc.result}})
			require.NoError(t, err)
			assert.Equal(t, tc.allowed, resp.Allowed)
		})
	}
}
