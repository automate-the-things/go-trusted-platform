// Copyright (c) 2026 Automate The Things, LLC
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
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// TestPublicNames_MatchTheFile holds the permission each MCP tool of the
// platform asks for; a tool that asks for none is written as open.
func TestPublicNames_MatchTheFile(t *testing.T) {
	var entries []publicnames.Entry
	for tool, permission := range platformToolTable() {
		if permission == "" {
			permission = "(open)"
		}
		entries = append(entries, publicnames.Entry{Name: tool, Type: permission})
	}
	publicnames.MatchFile(t, publicnames.KindPermissions, "mcp", entries)
}
