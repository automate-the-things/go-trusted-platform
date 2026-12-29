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
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUpdatePolicyChangesOnlyNamedFields: a policy update sends IAM only
// the fields its body names, so an update of the description alone leaves
// a priority another administrator changed meanwhile as it is; a body that
// names an empty description or a zero priority still sets it.
func TestUpdatePolicyChangesOnlyNamedFields(t *testing.T) {
	cases := map[string]struct {
		body     string
		wantDesc *string
		wantPrio *int
	}{
		"description only":  {body: `{"description":"reads only"}`, wantDesc: strPtr("reads only")},
		"priority only":     {body: `{"priority":7}`, wantPrio: intPtr(7)},
		"labels only":       {body: `{"labels":{"tier":"1"}}`},
		"explicit zeros":    {body: `{"description":"","priority":0}`, wantDesc: strPtr(""), wantPrio: intPtr(0)},
		"null is omitted":   {body: `{"description":null,"priority":null}`},
		"title-case zeros":  {body: `{"Description":"","Priority":0}`, wantDesc: strPtr(""), wantPrio: intPtr(0)},
		"upper-case values": {body: `{"DESCRIPTION":"x","PRIORITY":3}`, wantDesc: strPtr("x"), wantPrio: intPtr(3)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var req UpdatePolicyRequest
			require.NoError(t, json.Unmarshal([]byte(tc.body), &req))

			client := cov964NewClient()
			_, err := NewQuicBaaSIAMAdapter(client).UpdatePolicy(context.Background(), "tenant-a", "read-only", &req)
			require.NoError(t, err)

			sent := client.policies.updated
			require.NotNil(t, sent)
			assert.Equal(t, tc.wantDesc, sent.Description)
			assert.Equal(t, tc.wantPrio, sent.Priority)
		})
	}
}

func strPtr(s string) *string { return &s }

func intPtr(i int) *int { return &i }
