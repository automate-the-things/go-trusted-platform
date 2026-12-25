package iam

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
)

// noPolicyIAM fails the test when a refused policy reaches IAM.
type noPolicyIAM struct {
	iamsdk.Client
	t *testing.T
}

func (n noPolicyIAM) Policy() iamsdk.PolicyClient {
	n.t.Fatal("a policy that names a group reached IAM")
	return nil
}

// TestAdapterRefusesPolicyNamingGroup: IAM would store a policy that names a
// group and never apply it, so create and update refuse it as not supported.
func TestAdapterRefusesPolicyNamingGroup(t *testing.T) {
	const rules = "rules:\n  - {name: r, effect: deny, actions: ['*'], resources: ['*']}\n"
	for name, spec := range map[string]string{
		"bare spec":     "subjects: {groups: [ops]}\n" + rules,
		"wrapped spec":  "spec:\n  subjects: {groups: [ops]}\n  " + "rules:\n  - {name: r, effect: deny, actions: ['*'], resources: ['*']}\n",
		"full document": "apiVersion: iam.quicbaas.io/v1\nkind: Policy\nmetadata: {name: p}\nspec:\n  subjects: {groups: [ops]}\n  rules:\n  - {name: r, effect: deny, actions: ['*'], resources: ['*']}\n",
		"variable":      "subjects: {any: true}\nvariables: {g: subject.groups}\n" + rules,
	} {
		t.Run(name, func(t *testing.T) {
			adapter := NewQuicBaaSIAMAdapter(noPolicyIAM{t: t})
			_, createErr := adapter.CreatePolicy(context.Background(), "acme", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			_, updateErr := adapter.UpdatePolicy(context.Background(), "acme", "p", &UpdatePolicyRequest{SpecYAML: spec})
			for op, err := range map[string]error{"create": createErr, "update": updateErr} {
				require.ErrorIs(t, err, ErrGroupsNotSupported, op)
				require.True(t, verbRefused(err), "%s: %v", op, err)
			}
		})
	}
}

// TestPolicyConditionsNameGroup: subject.groups is found in a condition at
// any depth, and a condition on another field is not taken for it.
func TestPolicyConditionsNameGroup(t *testing.T) {
	const rule = "subjects: {any: true}\nrules:\n  - {name: r, effect: deny, actions: ['*'], resources: ['*'], "
	for conditions, want := range map[string]bool{
		`when: [{expression: "subject.groups contains 'ops'"}]`:                   true,
		`unless: [{expression: "'ops' in subject.groups"}]`:                       true,
		`when: [{or: [{not: {and: [{expression: "subject.groups == 'ops'"}]}}]}]`: true,
		`when: [{expression: "subject.roles contains 'ops'"}]`:                    false,
		`when: [{expression: "resource.subject.groups == 'ops'"}]`:                false,
	} {
		require.Equal(t, want, policyYAMLNamesGroup([]byte(rule+conditions+"}\n")), conditions)
	}
}
