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

package quic

import (
	"testing"

	dekpb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen/quicbaas/kms/v1"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestDEKMethodsRouteToTheKMSExtendedCategory pins the QUIC wire contract the
// daemon's DEK dispatcher serves.
func TestDEKMethodsRouteToTheKMSExtendedCategory(t *testing.T) {
	want := map[string]byte{
		dekpb.DEKManagement_CreateDEK_FullMethodName:      0x08,
		dekpb.DEKManagement_ListDEKs_FullMethodName:       0x09,
		dekpb.DEKManagement_GetDEK_FullMethodName:         0x0A,
		dekpb.DEKManagement_GetDEKStatus_FullMethodName:   0x0B,
		dekpb.DEKManagement_RotateDEK_FullMethodName:      0x0C,
		dekpb.DEKManagement_DeleteDEK_FullMethodName:      0x0D,
		dekpb.DEKManagement_SetDefaultDEK_FullMethodName:  0x0E,
		dekpb.DEKManagement_SetDEKSafety_FullMethodName:   0x0F,
		dekpb.DEKManagement_ClearDEKSafety_FullMethodName: 0x10,
	}
	for method, wantSub := range want {
		t.Run(method, func(t *testing.T) {
			if opcode := grpcMethodToOpcodeMap[method]; opcode != quicwire.OpKMSExtendedCategory {
				t.Fatalf("opcode = 0x%02x, want 0x%02x", opcode, quicwire.OpKMSExtendedCategory)
			}
			sub, ok := categorySubOpcodeMap[method]
			if !ok || sub != wantSub {
				t.Fatalf("sub-opcode = 0x%02x (mapped %v), want 0x%02x", sub, ok, wantSub)
			}
		})
	}
}

// TestDEKSubOpcodesDoNotCollide keeps the DEK subs off the key-lifecycle and
// CA subs that share OpKMSExtendedCategory.
func TestDEKSubOpcodesDoNotCollide(t *testing.T) {
	taken := map[byte]string{}
	for method, sub := range categorySubOpcodeMap {
		if grpcMethodToOpcodeMap[method] != quicwire.OpKMSExtendedCategory {
			continue
		}
		if other, dup := taken[sub]; dup {
			t.Errorf("sub-opcode 0x%02x is mapped by both %s and %s", sub, other, method)
		}
		taken[sub] = method
	}
	if len(taken) < len(dekMethodSubOpcodes) {
		t.Fatalf("%d sub-opcodes under 0xCD, want at least the %d DEK subs", len(taken), len(dekMethodSubOpcodes))
	}
}
