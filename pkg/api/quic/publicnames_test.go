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

package quic

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// TestPublicNames_MatchTheFile holds the permission each QUIC operation
// asks for. An operation is named by its opcode, or by its category and
// sub-opcode.
func TestPublicNames_MatchTheFile(t *testing.T) {
	var entries []publicnames.Entry
	for opcode, permission := range opcodePermissions {
		entries = append(entries, publicnames.Entry{Name: hexByte(opcode), Type: permission.Scope()})
	}
	for category, operations := range categoryPermissions {
		for sub, permission := range operations {
			entries = append(entries, publicnames.Entry{Name: hexByte(category) + "/" + hexByte(sub), Type: permission.Scope()})
		}
	}
	publicnames.MatchFile(t, publicnames.KindPermissions, "quic", entries)
}
