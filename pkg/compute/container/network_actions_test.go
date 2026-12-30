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

package container

import (
	"testing"
)

func TestBuildActionsString_964(t *testing.T) {
	nm := &SDNNetworkManager{}
	tests := []struct {
		name    string
		actions []OpenFlowAction
		want    string
	}{
		{"no actions allow by default", nil, "NORMAL"},
		{"allow", []OpenFlowAction{{Type: ActionAllow}}, "NORMAL"},
		{"drop", []OpenFlowAction{{Type: ActionDrop}}, "drop"},
		{"forward to port", []OpenFlowAction{{Type: ActionForward, Port: "7"}}, "output:7"},
		{"forward without port falls back", []OpenFlowAction{{Type: ActionForward}}, "NORMAL"},
		{"unknown type falls back", []OpenFlowAction{{Type: "bogus"}}, "NORMAL"},
		{"goto table", []OpenFlowAction{{Type: ActionGoto, Table: 3}}, "resubmit(,3)"},
		{
			"actions joined in order",
			[]OpenFlowAction{{Type: ActionForward, Port: "2"}, {Type: ActionGoto, Table: 1}, {Type: ActionDrop}},
			"output:2,resubmit(,1),drop",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nm.buildActionsString(tt.actions); got != tt.want {
				t.Fatalf("buildActionsString() = %q, want %q", got, tt.want)
			}
		})
	}
}
