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

package grpc

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// TestPublicNames_MatchTheFile holds the permission each gRPC method asks
// for: a role that grants a permission stops working when it is renamed.
func TestPublicNames_MatchTheFile(t *testing.T) {
	var entries []publicnames.Entry
	for method, permission := range grpcMethodPermissions {
		entries = append(entries, publicnames.Entry{Name: method, Type: permission})
	}
	publicnames.MatchFile(t, publicnames.KindPermissions, "grpc", entries)
}
