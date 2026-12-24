package iam

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readBackDocument is a policy document no layer may touch on a read: a
// comment line, a blank line, uneven spaces, a trailing space, a non-ASCII
// letter and no newline at the end. Tests compare its bytes, never parsed
// YAML.
const readBackDocument = "# read-back fixture: kept byte for byte\n\nspec:\n  rules:\n    -   name: café \n        effect:   allow\n        actions: [\"iam:get\"]"

// readBackOtherDocument is a second, different document, so a list shows
// that each policy keeps its own.
const readBackOtherDocument = "# other\nspec:\n   rules: []\t"

// readBackPolicies is an IAM backend that answers Get and List with the
// documents it holds, in the order given.
type readBackPolicies struct {
	iamsdk.PolicyClient
	policies []iamsdk.Policy
}

func (p *readBackPolicies) Get(_ context.Context, _, name string) (*iamsdk.Policy, error) {
	for i := range p.policies {
		if p.policies[i].Name == name {
			policy := p.policies[i]
			return &policy, nil
		}
	}
	return nil, fmt.Errorf("policy %q not found", name)
}

func (p *readBackPolicies) List(_ context.Context, _ string, _ *iamsdk.ListPoliciesRequest) (*iamsdk.ListPoliciesResponse, error) {
	return &iamsdk.ListPoliciesResponse{Policies: p.policies, TotalCount: int64(len(p.policies))}, nil
}

type readBackClient struct {
	*cov964Client
	policies *readBackPolicies
}

func (c *readBackClient) Policy() iamsdk.PolicyClient { return c.policies }

func readBackServer(t *testing.T, policies ...iamsdk.Policy) *httptest.Server {
	t.Helper()
	adapter := NewQuicBaaSIAMAdapter(&readBackClient{
		cov964Client: cov964NewClient(),
		policies:     &readBackPolicies{policies: policies},
	})
	return adminSessionIAMServer(t, adapter, &mockPEPClient{})
}

// TestPolicyReadBack_REST holds that a policy document read over REST is
// byte for byte the one the IAM backend returned.
//
// The two read routes encode the document differently, and both are the
// contract today: a get answers the adapter's PolicyResponse, where
// spec_yaml is a JSON string; a list answers protojson of
// ListIAMPoliciesResponse, where the document is the bytes field specYaml
// and so travels base64. Each sub-test decodes its own encoding.
func TestPolicyReadBack_REST(t *testing.T) {
	t.Parallel()
	const tenant = "tenant-a"

	t.Run("get", func(t *testing.T) {
		t.Parallel()
		server := readBackServer(t,
			iamsdk.Policy{Name: "kept", TenantID: tenant, Enabled: true, SpecYAML: []byte(readBackDocument)},
			iamsdk.Policy{Name: "empty", TenantID: tenant, Enabled: true},
		)
		client := server.Client()
		for name, want := range map[string]string{"kept": readBackDocument, "empty": ""} {
			url := fmt.Sprintf("%s/api/v1/iam/tenants/%s/policies/%s", server.URL, tenant, name)
			resp, err := client.Get(url)
			require.NoError(t, err, name)
			var body struct {
				Payload struct {
					Name     string  `json:"name"`
					SpecYAML *string `json:"spec_yaml"`
				} `json:"payload"`
			}
			err = json.NewDecoder(resp.Body).Decode(&body)
			require.NoError(t, resp.Body.Close())
			require.NoError(t, err, name)
			require.Equal(t, http.StatusOK, resp.StatusCode, name)
			assert.Equal(t, name, body.Payload.Name)
			got := ""
			if body.Payload.SpecYAML != nil {
				got = *body.Payload.SpecYAML
			}
			assert.Equal(t, []byte(want), []byte(got), "%s: the document is the backend's, byte for byte", name)
		}
	})

	t.Run("list", func(t *testing.T) {
		t.Parallel()
		server := readBackServer(t,
			iamsdk.Policy{Name: "beta", TenantID: tenant, Enabled: true, SpecYAML: []byte(readBackOtherDocument)},
			iamsdk.Policy{Name: "alpha", TenantID: tenant, Enabled: true, SpecYAML: []byte(readBackDocument)},
		)
		resp, err := server.Client().Get(fmt.Sprintf("%s/api/v1/iam/tenants/%s/policies", server.URL, tenant))
		require.NoError(t, err)
		var body struct {
			Payload struct {
				Policies []struct {
					Name     string `json:"name"`
					SpecYaml string `json:"specYaml"`
				} `json:"policies"`
			} `json:"payload"`
		}
		err = json.NewDecoder(resp.Body).Decode(&body)
		require.NoError(t, resp.Body.Close())
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)

		got := map[string][]byte{}
		for _, p := range body.Payload.Policies {
			doc, err := base64.StdEncoding.DecodeString(p.SpecYaml)
			require.NoError(t, err, "%s: specYaml is protojson bytes, base64", p.Name)
			got[p.Name] = doc
		}
		assert.Equal(t, map[string][]byte{
			"alpha": []byte(readBackDocument),
			"beta":  []byte(readBackOtherDocument),
		}, got, "each policy keeps its own document, byte for byte")
	})
}
