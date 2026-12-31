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
	qberrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Finding 9: a stored policy's labels reach the REST GetPolicy reply.
func TestGetPolicy_ReturnsStoredLabels(t *testing.T) {
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	adapter := NewQuicBaaSIAMAdapter(client)
	labels := map[string]string{"team": "ops", "tier": "gold"}
	_, err := adapter.CreatePolicy(ctx, supportTenant, &CreatePolicyRequest{
		Name:     "labelled-policy",
		Labels:   labels,
		SpecYAML: "spec:\n  rules:\n    - name: r\n      effect: allow\n      actions: [\"read\"]\n      resources: [\"*\"]\n",
	})
	require.NoError(t, err)
	got, err := adapter.GetPolicy(ctx, supportTenant, "labelled-policy")
	require.NoError(t, err)
	assert.Equal(t, labels, got.Labels)
	assert.Equal(t, labels, decodePolicy("tenant-a", &iamsdk.Policy{Name: "p", Labels: labels}).Labels)
}

func TestCov964ParsePolicyRulesFromYAML(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want []iamsdk.Rule
	}{
		{name: "empty document", yaml: "", want: nil},
		{name: "no rules", yaml: "spec:\n  description: none\n", want: nil},
		{
			name: "spec rules with deny effect",
			yaml: "spec:\n  rules:\n    - name: block\n      effect: deny\n      priority: 9\n      actions: [\"iam:delete\"]\n      resources: [\"tenant/*\"]\n",
			want: []iamsdk.Rule{{
				Name:      "block",
				Effect:    iamsdk.EffectDeny,
				Priority:  9,
				Actions:   []iamsdk.ActionMatcher{{Pattern: "iam:delete"}},
				Resources: []iamsdk.ResourceMatcher{{Pattern: "tenant/*"}},
			}},
		},
		{
			name: "top-level rules default to allow",
			yaml: "rules:\n  - name: read\n    actions: [\"iam:get\", \"iam:list\"]\n",
			want: []iamsdk.Rule{{
				Name:      "read",
				Effect:    iamsdk.EffectAllow,
				Actions:   []iamsdk.ActionMatcher{{Pattern: "iam:get"}, {Pattern: "iam:list"}},
				Resources: []iamsdk.ResourceMatcher{},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parsePolicyRulesFromYAML(tt.yaml)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// A rule document the adapter cannot carry to IAM intact is refused: a
// malformed (or still base64-encoded) document, and rules whose when/unless
// conditions or subjects the SDK's flat Rules slice would silently drop.
func TestCov964ParsePolicyRulesFromYAML_RefusesWhatItCannotCarry(t *testing.T) {
	for name, doc := range map[string]string{
		"malformed document": "spec: [",
		"base64 document":    "c3BlYzoKICBydWxlczogW10K",
		"when condition":     "spec:\n  rules:\n    - name: office\n      effect: allow\n      actions: [\"iam:get\"]\n      when:\n        - attribute: dept\n          equals: ops\n",
		"unless condition":   "rules:\n  - name: office\n    actions: [\"iam:get\"]\n    unless:\n      - attribute: dept\n        equals: ops\n",
		"subjects":           "rules:\n  - name: office\n    actions: [\"iam:get\"]\n    subjects: [\"user:bob\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parsePolicyRulesFromYAML(doc)
			var spec ErrInvalidPolicySpec
			require.ErrorAs(t, err, &spec)
		})
	}
}

// A rule key the parser does not know is refused: yaml.Unmarshal would
// drop it, so a misspelled subject restriction would vanish and a
// misspelled effect would fall back to allow.
func TestCov964ParsePolicyRulesFromYAML_RefusesUnknownRuleFields(t *testing.T) {
	for name, doc := range map[string]string{
		"misspelled subjects": "rules:\n  - name: office\n    actions: [\"iam:get\"]\n    subjcts: [\"user:bob\"]\n",
		"misspelled effect":   "spec:\n  rules:\n    - name: office\n      efect: deny\n      actions: [\"iam:get\"]\n",
		"unknown key":         "spec:\n  rules:\n    - name: office\n      actions: [\"iam:get\"]\n      condition: weekdays\n",
		"rule not a mapping":  "rules:\n  - office\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parsePolicyRulesFromYAML(doc)
			var spec ErrInvalidPolicySpec
			require.ErrorAs(t, err, &spec)
		})
	}
}

// The document's own metadata (apiVersion, kind, metadata, spec fields
// beside rules) stays accepted; only rule keys are strict.
func TestCov964ParsePolicyRulesFromYAML_KeepsDocumentMetadata(t *testing.T) {
	doc := "apiVersion: iam/v1\nkind: Policy\nmetadata:\n  name: office\n  labels: {team: ops}\nspec:\n  description: office hours\n  rules:\n    - name: office\n      effect: deny\n      priority: 3\n      actions: [\"iam:get\"]\n      resources: [\"*\"]\n"
	rules, err := parsePolicyRulesFromYAML(doc)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.Equal(t, iamsdk.EffectDeny, rules[0].Effect)
	assert.Equal(t, 3, rules[0].Priority)
}

// Creating a policy whose rule carries a condition never reaches IAM as an
// unconditional rule: the adapter refuses it as an invalid spec (HTTP 400).
func TestCov964Adapter_CreatePolicyRefusesConditionalRule(t *testing.T) {
	client := cov964NewClient()
	_, err := NewQuicBaaSIAMAdapter(client).CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{
		Name:     "office-only",
		SpecYAML: "spec:\n  rules:\n    - name: office\n      effect: allow\n      actions: [\"iam:get\"]\n      when:\n        - attribute: dept\n          equals: ops\n",
	})
	var spec ErrInvalidPolicySpec
	require.ErrorAs(t, err, &spec)
	assert.Nil(t, client.policies.created, "a conditional rule must not reach IAM")
}

func TestCov964Adapter_CreatePolicy(t *testing.T) {
	tests := []struct {
		name      string
		spec      string
		wantSpec  string
		wantRules []iamsdk.Rule
	}{
		{
			name:     "rules come from the spec",
			spec:     "apiVersion: iam/v1\nspec:\n  rules:\n    - name: read\n      actions: [\"iam:get\"]\n",
			wantSpec: "rules:\n    - name: read\n      actions: [\"iam:get\"]\n",
			wantRules: []iamsdk.Rule{{
				Name:      "read",
				Effect:    iamsdk.EffectAllow,
				Actions:   []iamsdk.ActionMatcher{{Pattern: "iam:get"}},
				Resources: []iamsdk.ResourceMatcher{},
			}},
		},
		{
			name:     "a bare policy spec is sent unchanged",
			spec:     "rules:\n  - name: read\n    actions: [iam:get]\n",
			wantSpec: "rules:\n  - name: read\n    actions: [iam:get]\n",
			wantRules: []iamsdk.Rule{{
				Name:      "read",
				Effect:    iamsdk.EffectAllow,
				Actions:   []iamsdk.ActionMatcher{{Pattern: "iam:get"}},
				Resources: []iamsdk.ResourceMatcher{},
			}},
		},
		{
			name: "a spec without rules gets the deny-all placeholder",
			spec: "",
			wantRules: []iamsdk.Rule{{
				Name:    "default",
				Effect:  iamsdk.EffectDeny,
				Actions: []iamsdk.ActionMatcher{{Pattern: "*"}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := cov964NewClient()

			resp, err := NewQuicBaaSIAMAdapter(client).CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{
				Name:        "audit",
				Description: "audit access",
				Priority:    4,
				SpecYAML:    tt.spec,
				Labels:      map[string]string{"team": "sec"},
			})

			require.NoError(t, err)
			sent := client.policies.created
			assert.Equal(t, tt.wantRules, sent.Rules)
			assert.True(t, sent.Enabled)
			assert.Equal(t, 4, sent.Priority)
			assert.Equal(t, tt.wantSpec, string(sent.SpecYAML))
			assert.Equal(t, map[string]string{"team": "sec"}, sent.Labels)
			assert.Equal(t, "audit", resp.Name)
			assert.Equal(t, "tenant-a", resp.TenantID)
			assert.Equal(t, int32(4), resp.Priority)
			require.NotNil(t, resp.CreatedAt)
			assert.Nil(t, resp.UpdatedAt)
		})
	}
}

func TestCov964Adapter_CreatePolicyErrors(t *testing.T) {
	_, err := NewQuicBaaSIAMAdapter(cov964NewClient()).CreatePolicy(context.Background(), "tenant-a", nil)
	require.Error(t, err)

	client := cov964NewClient()
	client.policies.err = cov964Unavailable{}
	_, err = NewQuicBaaSIAMAdapter(client).CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "audit"})
	assert.ErrorIs(t, err, cov964Unavailable{})
}

func TestCov964Adapter_GetListDeletePolicy(t *testing.T) {
	ctx := context.Background()
	client := cov964NewClient()
	adapter := NewQuicBaaSIAMAdapter(client)

	got, err := adapter.GetPolicy(ctx, "tenant-a", "read-only")
	require.NoError(t, err)
	assert.Equal(t, &PolicyResponse{Name: "read-only", TenantID: "tenant-a", Description: "reads", Priority: 3, SpecYAML: "rules: []"}, got)
	_, err = adapter.GetPolicy(ctx, "tenant-a", "missing")
	cov964RequireNotFound(t, err, "policy", "missing")

	list, err := adapter.ListPolicies(ctx, "tenant-a", 20, 0)
	require.NoError(t, err)
	assert.Zero(t, client.policies.listed.Limit, "the adapter reads every policy and pages locally")
	require.Len(t, list.Policies, 1)
	assert.Equal(t, "tenant-a", list.Policies[0].TenantID)
	assert.Equal(t, int64(1), list.Total)
	list, err = adapter.ListPolicies(ctx, "tenant-a", 0, 5)
	require.NoError(t, err)
	assert.Empty(t, list.Policies, "an offset past the end answers an empty page")

	require.NoError(t, adapter.DeletePolicy(ctx, "tenant-a", "read-only"))
	cov964RequireNotFound(t, adapter.DeletePolicy(ctx, "tenant-a", "read-only"), "policy", "read-only")

	client.policies.err = cov964Unavailable{}
	_, err = adapter.ListPolicies(ctx, "tenant-a", 1, 0)
	assert.ErrorIs(t, err, cov964Unavailable{})
}

func TestCov964Adapter_UpdatePolicy(t *testing.T) {
	ctx := context.Background()
	client := cov964NewClient()
	adapter := NewQuicBaaSIAMAdapter(client)

	resp, err := adapter.UpdatePolicy(ctx, "tenant-a", "read-only", &UpdatePolicyRequest{
		Description: "reads only",
		Priority:    8,
		Labels:      map[string]string{"tier": "1"},
	})
	require.NoError(t, err)
	sent := client.policies.updated
	assert.Equal(t, "reads only", *sent.Description)
	assert.Equal(t, 8, *sent.Priority)
	assert.Equal(t, map[string]string{"tier": "1"}, sent.Labels)
	assert.Equal(t, "reads only", resp.Description)
	assert.Equal(t, int32(8), resp.Priority)
	require.NotNil(t, resp.UpdatedAt)

	_, err = adapter.UpdatePolicy(ctx, "tenant-a", "missing", &UpdatePolicyRequest{})
	cov964RequireNotFound(t, err, "policy", "missing")
}

func TestCov964Adapter_UpdatePolicyRefusesBeforeTheSDK(t *testing.T) {
	tests := []struct {
		name string
		req  *UpdatePolicyRequest
	}{
		{name: "nil request", req: nil},
		{name: "spec yaml cannot be updated in place", req: &UpdatePolicyRequest{SpecYAML: "rules: []"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := cov964NewClient()

			_, err := NewQuicBaaSIAMAdapter(client).UpdatePolicy(context.Background(), "tenant-a", "read-only", tt.req)

			require.Error(t, err)
			assert.Nil(t, client.policies.updated, "the SDK must not be called")
		})
	}
}

func TestCov964Adapter_ValidatePolicy(t *testing.T) {
	client := cov964NewClient()
	client.policies.validRes = &iamsdk.ValidationResult{
		Valid:  false,
		Errors: []iamsdk.ValidationError{{Field: "spec.rules", Message: "rules are required"}},
	}
	adapter := NewQuicBaaSIAMAdapter(client)

	resp, err := adapter.ValidatePolicy(context.Background(), "tenant-a", "spec: {}")

	require.NoError(t, err)
	assert.Equal(t, &ValidatePolicyResponse{Valid: false, Errors: []string{"rules are required"}}, resp)
	assert.Equal(t, "tenant-a", client.policies.validated.TenantID)
	assert.Equal(t, []byte("spec: {}"), client.policies.validated.SpecYAML)

	client.policies.err = cov964Unavailable{}
	_, err = adapter.ValidatePolicy(context.Background(), "tenant-a", "spec: {}")
	assert.ErrorIs(t, err, cov964Unavailable{})
}

func TestCov964Adapter_TestPolicySendsOneInlineCase(t *testing.T) {
	client := cov964NewClient()
	client.policies.testRes = &iamsdk.TestPolicyResponse{Passed: 1}

	resp, err := NewQuicBaaSIAMAdapter(client).TestPolicy(context.Background(), "tenant-a", &TestPolicyRequest{
		SubjectID: "user-1",
		Roles:     []string{"viewer"},
		Groups:    []string{"ops"},
		Action:    "iam:get",
		Resource:  "tenant/a",
		Context:   map[string]string{"ip": "10.0.0.1"},
	})

	// The REST shape names no policy, so the SDK rejects the request before
	// it reaches the server and the adapter returns that error.
	require.Error(t, err)
	assert.True(t, qberrors.IsInvalidInput(err), "want the SDK's invalid-input error, got %v", err)
	assert.Equal(t, "policy name is required", qberrors.Message(err))
	assert.Nil(t, resp)

	require.NotNil(t, client.policies.tested)
	assert.Empty(t, client.policies.tested.PolicyName)
	require.Len(t, client.policies.tested.TestCases, 1)
	tc := client.policies.tested.TestCases[0]
	assert.Equal(t, "rest-inline", tc.Name)
	assert.Equal(t, iamsdk.Subject{ID: "user-1", TenantID: "tenant-a", Roles: []string{"viewer"}, Groups: []string{"ops"}}, tc.Subject)
	assert.Equal(t, "iam:get", tc.Action)
	assert.Equal(t, "tenant/a", tc.Resource)
	assert.Equal(t, map[string]interface{}{"ip": "10.0.0.1"}, tc.Context)
}

// A REST test request that names its policy reaches the SDK with that name,
// so the pinned client evaluates it instead of refusing it.
func TestCov964Adapter_TestPolicyCarriesPolicyName(t *testing.T) {
	client := cov964NewClient()
	client.policies.testRes = &iamsdk.TestPolicyResponse{Passed: 1, Results: []iamsdk.TestCaseResult{{
		Passed: true, ActualResult: iamsdk.EffectAllow, MatchedRule: "read",
	}}}

	resp, err := NewQuicBaaSIAMAdapter(client).TestPolicy(context.Background(), "tenant-a", &TestPolicyRequest{
		PolicyName: "read-only",
		SubjectID:  "user-1",
		Action:     "iam:get",
		Resource:   "tenant/a",
	})
	require.NoError(t, err)
	require.NotNil(t, client.policies.tested)
	assert.Equal(t, "read-only", client.policies.tested.PolicyName)
	assert.Equal(t, &TestPolicyResponse{Allowed: true, MatchedRule: "read"}, resp)
}

func TestCov964Adapter_TestPolicyResultDecides(t *testing.T) {
	tests := []struct {
		name string
		res  *iamsdk.TestPolicyResponse
		want *TestPolicyResponse
	}{
		{
			name: "passing deny case is not allowed",
			res: &iamsdk.TestPolicyResponse{Passed: 1, Results: []iamsdk.TestCaseResult{{
				Passed: true, ExpectedResult: iamsdk.EffectDeny, ActualResult: iamsdk.EffectDeny, MatchedRule: "block",
			}}},
			want: &TestPolicyResponse{Allowed: false, MatchedRule: "block"},
		},
		{
			name: "failing case whose actual decision is allow is allowed",
			res: &iamsdk.TestPolicyResponse{Failed: 1, Results: []iamsdk.TestCaseResult{{
				Passed: false, ExpectedResult: iamsdk.EffectDeny, ActualResult: iamsdk.EffectAllow, MatchedRule: "read",
			}}},
			want: &TestPolicyResponse{Allowed: true, MatchedRule: "read"},
		},
		{
			name: "passing allow case is allowed",
			res: &iamsdk.TestPolicyResponse{Passed: 1, Results: []iamsdk.TestCaseResult{{
				Passed: true, ExpectedResult: iamsdk.EffectAllow, ActualResult: iamsdk.EffectAllow, MatchedRule: "read",
			}}},
			want: &TestPolicyResponse{Allowed: true, MatchedRule: "read"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := testPolicyResponseFromSDK(tt.res)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// A test with no decision for the case is an evaluation error, never a
// zero-valued "denied".
func TestCov964Adapter_TestPolicyWithoutDecisionIsAnError(t *testing.T) {
	for name, res := range map[string]*iamsdk.TestPolicyResponse{
		"nil response":        nil,
		"no results":          {Passed: 1},
		"evaluation error":    {Failed: 1, Results: []iamsdk.TestCaseResult{{Error: "rule compile failed"}}},
		"unrecognised effect": {Results: []iamsdk.TestCaseResult{{ActualResult: iamsdk.Effect(99)}}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := testPolicyResponseFromSDK(res)
			var none ErrPolicyTestNoDecision
			require.ErrorAs(t, err, &none)
			assert.Nil(t, got)
		})
	}
}

// The named test carries the caller's subject attributes, converted the
// way CheckPermission converts them.
func TestCov964Adapter_TestPolicyCarriesSubjectAttributes(t *testing.T) {
	client := cov964NewClient()
	client.policies.testRes = &iamsdk.TestPolicyResponse{Results: []iamsdk.TestCaseResult{{ActualResult: iamsdk.EffectAllow}}}
	_, err := NewQuicBaaSIAMAdapter(client).TestPolicy(context.Background(), "tenant-a", &TestPolicyRequest{
		PolicyName: "dept-only",
		SubjectID:  "user-1",
		Action:     "iam:get",
		Resource:   "tenant/a",
		Attributes: map[string]string{"dept": "ops"},
	})
	require.NoError(t, err)
	require.NotNil(t, client.policies.tested)
	assert.Equal(t, map[string]interface{}{"dept": "ops"}, client.policies.tested.TestCases[0].Subject.Attributes)
}

func TestCov964Adapter_TestPolicyErrors(t *testing.T) {
	client := cov964NewClient()
	_, err := NewQuicBaaSIAMAdapter(client).TestPolicy(context.Background(), "tenant-a", nil)
	require.Error(t, err)
	assert.Nil(t, client.policies.tested, "the SDK must not be called")

	_, err = NewQuicBaaSIAMAdapter(client).TestPolicy(context.Background(), "", &TestPolicyRequest{})
	assert.True(t, qberrors.IsInvalidInput(err), "want the SDK's invalid-input error, got %v", err)
	assert.Equal(t, "tenant ID is required", qberrors.Message(err))
}
