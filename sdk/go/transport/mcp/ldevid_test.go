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
	"slices"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/services/idevid"
)

// TestLDevIDMCPMapping verifies the LDevID create RPC maps to the
// idevid_create_ldevid MCP tool registered server-side.
func TestLDevIDMCPMapping(t *testing.T) {
	tool, ok := grpcMethodToMCPToolMap[platformv1.IDevIDService_CreateLDevID_FullMethodName]
	if !ok {
		t.Fatalf("CreateLDevID not mapped to an MCP tool")
	}
	if tool != "idevid_create_ldevid" {
		t.Fatalf("CreateLDevID tool = %q, want idevid_create_ldevid", tool)
	}
}

// GetIDevIDChainDomain reads the certificates in the tool's order and the
// verdict through the MCP connection.
func TestGetIDevIDChainDomain_OverMCP(t *testing.T) {
	var calls []toolCall
	adapter := provisioningTestServer(t, map[string]interface{}{
		"idevid_get_chain": &platformv1.GetIDevIDChainResponse{
			Certificates: []*platformv1.DeviceIdentityCertificate{
				{SubjectCn: "device", IssuerCn: "intermediate"},
				{SubjectCn: "intermediate", IssuerCn: "root"},
				{SubjectCn: "root", IssuerCn: "root"},
			},
			Verdict: &platformv1.IDevIDChainVerdict{
				Status:      platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_INVALID,
				Position:    3,
				Certificate: "CN=root",
				Reason:      "the root is not an anchor",
			},
		},
	}, &calls)

	client, err := idevid.NewClient(adapter)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	chain, err := client.GetIDevIDChainDomain(context.Background())
	if err != nil {
		t.Fatalf("GetIDevIDChainDomain: %v", err)
	}
	if len(calls) != 1 || calls[0].Name != "idevid_get_chain" || len(calls[0].Arguments) != 0 {
		t.Fatalf("calls = %v, want one idevid_get_chain call without arguments", calls)
	}
	subjects := make([]string, 0, len(chain.Certificates))
	for _, cert := range chain.Certificates {
		subjects = append(subjects, cert.SubjectCN)
	}
	if want := []string{"device", "intermediate", "root"}; !slices.Equal(subjects, want) {
		t.Errorf("subjects = %v, want %v", subjects, want)
	}
	want := idevid.IDevIDChainVerdict{
		Status:      idevid.IDevIDChainStatusInvalid,
		Position:    3,
		Certificate: "CN=root",
		Reason:      "the root is not an anchor",
	}
	if chain.Verdict != want {
		t.Errorf("verdict = %+v, want %+v", chain.Verdict, want)
	}
}
