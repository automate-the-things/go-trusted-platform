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

	"github.com/stretchr/testify/require"
)

// lbNumberRecorder reports one number of the VIP each load balancer call
// carries: number picks it from the VIP's port and backends.
type lbNumberRecorder struct {
	*mockServiceProvider
	record func(value interface{})
	number func(port uint16, backends []*LBBackendRequest) interface{}
}

func (p *lbNumberRecorder) GatewayLBVIPAdd(_ context.Context, req *LBVIPAddRequest) (interface{}, error) {
	p.record(p.number(req.Port, req.Backends))
	return map[string]interface{}{}, nil
}

func (p *lbNumberRecorder) GatewayLBVIPRemove(_ context.Context, _, _ string, port uint16) error {
	p.record(p.number(port, nil))
	return nil
}

func (p *lbNumberRecorder) GatewayLBVIPGet(_ context.Context, _, _ string, port uint16) (interface{}, error) {
	p.record(p.number(port, nil))
	return map[string]interface{}{}, nil
}

func (p *lbNumberRecorder) GatewayLBVIPSetBackends(_ context.Context, _, _ string, port uint16, backends []*LBBackendRequest) (interface{}, error) {
	p.record(p.number(port, backends))
	return map[string]interface{}{}, nil
}

func TestGatewayLBToolsNumberArguments(t *testing.T) {
	registryFor := func(number func(uint16, []*LBBackendRequest) interface{}) func(func(interface{})) *ToolRegistry {
		return func(record func(interface{})) *ToolRegistry {
			return NewToolRegistry(&lbNumberRecorder{newMockServiceProvider(), record, number}, newTestLogger())
		}
	}
	const above = float64(65536)
	backend := func(numbers map[string]interface{}) []interface{} {
		entry := map[string]interface{}{"address": "192.0.2.7"}
		for key, value := range numbers {
			entry[key] = value
		}
		return []interface{}{entry}
	}

	t.Run("vip port", func(t *testing.T) {
		target := map[string]interface{}{
			"protocol": "tcp",
			"address":  "203.0.113.10",
			"backends": backend(map[string]interface{}{"port": float64(8443)}),
		}
		runNumberArgCases(t, registryFor(func(port uint16, _ []*LBBackendRequest) interface{} { return port }), []numberArgCase{
			{tool: "gateway_lb_vip_add", arg: "port", args: target, above: above, missingErr: ErrLBVIPTargetRequired},
			{tool: "gateway_lb_vip_remove", arg: "port", args: target, above: above, missingErr: ErrLBVIPTargetRequired},
			{tool: "gateway_lb_vip_get", arg: "port", args: target, above: above, missingErr: ErrLBVIPTargetRequired},
			{tool: "gateway_lb_vip_set_backends", arg: "port", args: target, above: above, missingErr: ErrLBVIPTargetRequired},
		})
	})

	for _, tool := range []string{"gateway_lb_vip_add", "gateway_lb_vip_set_backends"} {
		t.Run("backend port", func(t *testing.T) {
			args := lbTargetArgs()
			args["backends"] = backend(nil)
			runNumberArgCases(t, registryFor(func(_ uint16, backends []*LBBackendRequest) interface{} { return backends[0].Port }), []numberArgCase{{
				tool: tool, arg: "backend port", args: args, above: above, missingErr: ErrLBBackendsRequired,
				put: func(args map[string]interface{}, value interface{}) {
					args["backends"] = backend(map[string]interface{}{"port": value})
				},
			}})
		})
		t.Run("backend weight", func(t *testing.T) {
			args := lbTargetArgs()
			args["backends"] = backend(map[string]interface{}{"port": float64(8443)})
			runNumberArgCases(t, registryFor(func(_ uint16, backends []*LBBackendRequest) interface{} { return backends[0].Weight }), []numberArgCase{{
				tool: tool, arg: "backend weight", args: args, above: above, missing: "0",
				put: func(args map[string]interface{}, value interface{}) {
					args["backends"] = backend(map[string]interface{}{"port": float64(8443), "weight": value})
				},
			}})
		})
	}
}

// TestGatewayLBToolsNameABackendWithoutAPort checks that a backend whose port
// is 0 or missing is refused by an error that names the port and its range.
func TestGatewayLBToolsNameABackendWithoutAPort(t *testing.T) {
	for _, tool := range []string{"gateway_lb_vip_add", "gateway_lb_vip_set_backends"} {
		for _, backend := range []map[string]interface{}{
			{"address": "192.0.2.7", "port": float64(0)},
			{"address": "192.0.2.7"},
		} {
			args := lbTargetArgs()
			args["backends"] = []interface{}{backend}
			_, err := NewToolRegistry(newMockServiceProvider(), newTestLogger()).ExecuteTool(context.Background(), tool, args)
			require.ErrorIsf(t, err, ErrLBBackendsRequired, "%s %v", tool, backend)
			require.ErrorContainsf(t, err, "backend port must be between 1 and 65535", "%s %v", tool, backend)
			var invalid ErrInvalidArgument
			require.ErrorAsf(t, err, &invalid, "%s %v", tool, backend)
		}
	}
}
