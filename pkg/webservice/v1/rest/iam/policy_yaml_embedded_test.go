//go:build raft

package iam_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// embeddedPolicyRule is one rule of a read-back policy document.
type embeddedPolicyRule struct {
	Name      string   `yaml:"name"`
	Effect    string   `yaml:"effect"`
	Actions   []string `yaml:"actions"`
	Resources []string `yaml:"resources"`
}

// embeddedPolicyRules decodes the rules of a read-back spec_yaml.
func embeddedPolicyRules(t *testing.T, specYAML string) []embeddedPolicyRule {
	t.Helper()
	require.NotEmpty(t, specYAML, "the policy must be read back with its spec_yaml")
	var doc struct {
		Spec struct {
			Rules []embeddedPolicyRule `yaml:"rules"`
		} `yaml:"spec"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(specYAML), &doc), specYAML)
	return doc.Spec.Rules
}

// TestEmbeddedPolicySpecYAMLRoundTrips: against the pinned go-quicbaas
// backend, a policy created from spec_yaml is read back with a spec_yaml
// carrying its rules, an update carrying spec_yaml replaces them (no 400),
// and the next read returns the new document.
func TestEmbeddedPolicySpecYAMLRoundTrips(t *testing.T) {
	const tenantID = "tenant-policy-yaml"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	ctx := context.Background()

	created, err := adapter.CreatePolicy(ctx, tenantID, &iam.CreatePolicyRequest{
		Name: "readers", Description: "read everything", Priority: 10,
		SpecYAML: "spec:\n  rules:\n    - name: read-all\n      effect: allow\n      actions: [read]\n      resources: [\"*\"]\n",
	})
	require.NoError(t, err)
	want := []embeddedPolicyRule{{Name: "read-all", Effect: "allow", Actions: []string{"read"}, Resources: []string{"*"}}}
	assert.Equal(t, want, embeddedPolicyRules(t, created.SpecYAML))

	got, err := adapter.GetPolicy(ctx, tenantID, "readers")
	require.NoError(t, err)
	assert.Equal(t, want, embeddedPolicyRules(t, got.SpecYAML))

	updated, err := adapter.UpdatePolicy(ctx, tenantID, "readers", &iam.UpdatePolicyRequest{
		SpecYAML: "spec:\n  rules:\n    - name: no-writes\n      effect: deny\n      actions: [write]\n      resources: [\"devices/*\"]\n",
	})
	require.NoError(t, err, "an update carrying spec_yaml must be applied")
	want = []embeddedPolicyRule{{Name: "no-writes", Effect: "deny", Actions: []string{"write"}, Resources: []string{"devices/*"}}}
	assert.Equal(t, want, embeddedPolicyRules(t, updated.SpecYAML))

	got, err = adapter.GetPolicy(ctx, tenantID, "readers")
	require.NoError(t, err)
	assert.Equal(t, want, embeddedPolicyRules(t, got.SpecYAML))
	assert.Equal(t, "read everything", got.Description, "a spec_yaml update keeps the description")
	assert.Equal(t, int32(10), got.Priority, "a spec_yaml update keeps the priority")
}
