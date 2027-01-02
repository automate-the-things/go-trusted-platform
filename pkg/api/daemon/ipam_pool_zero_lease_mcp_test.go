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

package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// TestIPAMPoolUpdate_MCPLeaseTime calls the MCP tool: a lease time of 0 is
// stored, a missing or null one keeps the pool's value, and a negative one is
// refused.
func TestIPAMPoolUpdate_MCPLeaseTime(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    map[string]any
		lease   time.Duration
		refused bool
	}{
		{"zero", map[string]any{"lease_duration_seconds": float64(0)}, 0, false},
		{"zero as text", map[string]any{"lease_duration_seconds": "0"}, 0, false},
		{"missing", map[string]any{"description": "edge"}, heldLease, false},
		{"null", map[string]any{"lease_duration_seconds": nil}, heldLease, false},
		{"positive", map[string]any{"lease_duration_seconds": float64(60)}, time.Minute, false},
		{"negative", map[string]any{"lease_duration_seconds": float64(-1)}, heldLease, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alloc := newDurationPool(t)
			tools := mcp.NewToolRegistry(NewMCPServiceProvider(&MCPServiceProviderConfig{IPAMService: alloc}), logging.DefaultLogger())
			tc.args["pool_id"] = "prov"

			_, err := tools.ExecuteTool(context.Background(), "gateway_ipam_pool_update", tc.args)

			assert.Equal(t, tc.refused, err != nil, "%v", err)
			requireDurations(t, alloc, tc.lease, heldInactivity)
		})
	}
}
