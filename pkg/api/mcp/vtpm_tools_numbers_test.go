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
	"math"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

func TestVTPMListNumberArguments(t *testing.T) {
	registryFor := func(number func(*vtpm.ListOptions) int) func(func(interface{})) *ToolRegistry {
		return func(record func(interface{})) *ToolRegistry {
			p := newMockServiceProvider()
			p.vtpmListFunc = func(_ context.Context, opts *vtpm.ListOptions) ([]interface{}, error) {
				record(number(opts))
				return nil, nil
			}
			return NewToolRegistry(p, newTestLogger())
		}
	}
	const above = float64(math.MaxInt32 + 1)

	for _, tool := range []string{"vtpm_list", "vtpm_bundle_list"} {
		runNumberArgCases(t, registryFor(func(o *vtpm.ListOptions) int { return o.Limit }),
			[]numberArgCase{{tool: tool, arg: "limit", above: above, missing: "0"}})
		runNumberArgCases(t, registryFor(func(o *vtpm.ListOptions) int { return o.Offset }),
			[]numberArgCase{{tool: tool, arg: "offset", above: above, missing: "0"}})
	}
}
