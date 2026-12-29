// Copyright (c) 2026 Jeremy Hahn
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

package iam

import (
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestGroupFromProto_MembersUnavailable: the reason the members are not the
// group's member list is kept, so a caller never reads an empty list as a
// group with no members.
func TestGroupFromProto_MembersUnavailable(t *testing.T) {
	g := GroupFromProto(&platformv1.IAMGroup{Id: "ops", MembersUnavailable: "member lookup timed out"})
	if g.MembersUnavailable != "member lookup timed out" {
		t.Fatalf("MembersUnavailable = %q, want the proto reason", g.MembersUnavailable)
	}

	g = GroupFromProto(&platformv1.IAMGroup{Id: "ops", Members: []string{"alice"}})
	if g.MembersUnavailable != "" || len(g.Members) != 1 {
		t.Fatalf("listed group = %+v, want its member and no reason", g)
	}
}
