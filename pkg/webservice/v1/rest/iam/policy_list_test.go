package iam

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cursorPolicies answers its policies in cursor pages of pageSize, in the
// order given (an upstream order the adapter must not rely on).
type cursorPolicies struct {
	iamsdk.PolicyClient
	policies []iamsdk.Policy
	pageSize int
	// stuck makes every page claim more with the same cursor.
	stuck bool
	calls int
}

func (c *cursorPolicies) List(_ context.Context, _ string, req *iamsdk.ListPoliciesRequest) (*iamsdk.ListPoliciesResponse, error) {
	c.calls++
	if c.stuck {
		return &iamsdk.ListPoliciesResponse{Policies: c.policies[:1], HasMore: true, NextCursor: "again"}, nil
	}
	start := 0
	if req.Cursor != "" {
		for i, p := range c.policies {
			if p.Name == req.Cursor {
				start = i
			}
		}
	}
	end := min(start+c.pageSize, len(c.policies))
	resp := &iamsdk.ListPoliciesResponse{Policies: c.policies[start:end], TotalCount: int64(len(c.policies))}
	if end < len(c.policies) {
		resp.HasMore = true
		resp.NextCursor = c.policies[end].Name
	}
	return resp, nil
}

type cursorPoliciesClient struct {
	*cov964Client
	policies *cursorPolicies
}

func (c *cursorPoliciesClient) Policy() iamsdk.PolicyClient { return c.policies }

func TestListPoliciesOverREST_StablePagesWhateverTheUpstreamOrder(t *testing.T) {
	t.Parallel()
	const tenant = "tenant-a"
	policy := func(name string) iamsdk.Policy {
		return iamsdk.Policy{Name: name, TenantID: tenant, Enabled: true}
	}
	shuffled := []iamsdk.Policy{policy("p3"), policy("p1"), policy("p5"), policy("p2"), policy("p4")}
	reversed := []iamsdk.Policy{policy("p5"), policy("p4"), policy("p3"), policy("p2"), policy("p1")}
	upstream := &cursorPolicies{pageSize: 2}
	adapter := NewQuicBaaSIAMAdapter(&cursorPoliciesClient{cov964Client: cov964NewClient(), policies: upstream})
	server := adminSessionIAMServer(t, adapter, &mockPEPClient{})

	want := [][]string{{"p1", "p2"}, {"p3", "p4"}, {"p5"}}
	for name, order := range map[string][]iamsdk.Policy{"shuffled": shuffled, "reversed": reversed} {
		upstream.policies = order
		for i, page := range want {
			url := fmt.Sprintf("%s/api/v1/iam/tenants/%s/policies?limit=2&offset=%d", server.URL, tenant, i*2)
			resp, err := server.Client().Get(url)
			require.NoError(t, err, "%s page %d", name, i+1)
			var body struct {
				Payload struct {
					Policies []struct {
						Name string `json:"name"`
					} `json:"policies"`
					Total string `json:"total"`
				} `json:"payload"`
			}
			err = json.NewDecoder(resp.Body).Decode(&body)
			require.NoError(t, resp.Body.Close())
			require.NoError(t, err, "%s page %d", name, i+1)
			require.Equal(t, http.StatusOK, resp.StatusCode, "%s page %d", name, i+1)
			got := make([]string, 0, len(body.Payload.Policies))
			for _, p := range body.Payload.Policies {
				got = append(got, p.Name)
			}
			assert.Equal(t, page, got, "%s page %d", name, i+1)
			assert.Equal(t, "5", body.Payload.Total, "%s page %d", name, i+1)
		}
	}
}

func TestListPolicies_RefusesAPageThatClaimsMoreWithoutANewCursor(t *testing.T) {
	t.Parallel()
	upstream := &cursorPolicies{policies: []iamsdk.Policy{{Name: "p1"}}, stuck: true}
	adapter := NewQuicBaaSIAMAdapter(&cursorPoliciesClient{cov964Client: cov964NewClient(), policies: upstream})

	list, err := adapter.ListPolicies(context.Background(), "tenant-a", 10, 0)
	require.Error(t, err)
	assert.Nil(t, list)
	assert.Contains(t, err.Error(), `tenant "tenant-a"`)
	assert.Equal(t, 2, upstream.calls, "the repeated cursor is refused on its second sight")
}
