//go:build raft

package iam_test

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// The console creates a policy from its form and tests one case against
// it: on go-quicbaas v0.16.2's embedded IAM the decision must follow the
// stored policy, allow for the granted action and deny for another.
func TestEmbeddedTestPolicyDecidesFromTheStoredPolicy(t *testing.T) {
	const tenantID = "7a1d2e3f-4b5c-4d6e-8f70-112233445566"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	ctx := context.Background()

	spec := `apiVersion: v1
kind: Policy
metadata:
  name: "e2e-policy"
  tenant: "` + tenantID + `"
  description: "created by the test"
spec:
  rules:
    - name: rule-1
      effect: allow
      actions: ["read"]
      resources: ["kv://e2e/*"]`
	if _, err := adapter.CreatePolicy(ctx, tenantID, &iam.CreatePolicyRequest{
		Name: "e2e-policy", Description: "created by the test", SpecYAML: spec,
	}); err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}

	cases := []struct {
		action string
		want   bool
	}{{"read", true}, {"delete", false}}
	for _, c := range cases {
		resp, err := adapter.TestPolicy(ctx, tenantID, &iam.TestPolicyRequest{
			PolicyName: "e2e-policy", SubjectID: "user:e2e", Action: c.action, Resource: "kv://e2e/item",
		})
		if err != nil {
			t.Fatalf("TestPolicy %s: %v", c.action, err)
		}
		if resp.Allowed != c.want {
			t.Fatalf("TestPolicy %s: allowed=%v, want %v (matched rule %q)", c.action, resp.Allowed, c.want, resp.MatchedRule)
		}
	}
}
