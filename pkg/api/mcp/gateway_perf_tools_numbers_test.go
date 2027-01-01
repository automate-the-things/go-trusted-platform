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

package mcp

import (
	"context"
	"testing"
)

// perfNumberRecorder reports the count or the zone each measurement carries.
type perfNumberRecorder struct {
	*mockServiceProvider
	record func(value interface{})
}

func (p *perfNumberRecorder) GatewayPerfFlows(_ context.Context, _ string, count int, _ bool) (interface{}, error) {
	p.record(count)
	return map[string]interface{}{}, nil
}

func (p *perfNumberRecorder) GatewayPerfConntrack(_ context.Context, zone int) (interface{}, error) {
	p.record(zone)
	return map[string]interface{}{}, nil
}

func TestGatewayPerfToolsNumberArguments(t *testing.T) {
	runNumberArgCases(t, func(record func(interface{})) *ToolRegistry {
		return NewToolRegistry(&perfNumberRecorder{newMockServiceProvider(), record}, newTestLogger())
	}, []numberArgCase{
		{tool: "gateway_perf_flows", arg: "count", above: float64(100001), missing: "0"},
		{tool: "gateway_perf_conntrack", arg: "zone", above: float64(65536), missing: "-1"},
	})
}
