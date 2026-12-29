//go:build integration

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

package sdn

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// =============================================================================
// Overlay Multi-Protocol Test Suite
// =============================================================================

// TestOverlayMultiProtocol runs all overlay/gateway/IPAM tests across all protocol adapters.
// This ensures feature parity across CLI, REST, gRPC, QUIC, MCP, and Unix protocols.
func TestOverlayMultiProtocol(t *testing.T) {
	ctx, cancel := LongRunningTestContext()
	// Use t.Cleanup instead of defer cancel() because subtests use t.Parallel().
	// With t.Parallel(), the parent function returns before subtests start,
	// so defer cancel() would cancel the context before subtests can use it.
	// t.Cleanup runs after ALL subtests (including parallel ones) complete.
	t.Cleanup(cancel)

	adapters := getOverlayAdapters()

	gate := helpers.NewAdapterGate(t, "sdn", helpers.AdapterNames(adapters)...)
	for _, adapter := range adapters {
		adapter := adapter // capture range variable
		t.Run(adapter.Name(), func(t *testing.T) {
			t.Parallel()

			// Setup adapter
			gate.RequireSetup(t, adapter.Name(), adapter.Setup(ctx))
			defer func() {
				if err := adapter.Teardown(); err != nil {
					t.Logf("Warning: teardown failed for %s: %v", adapter.Name(), err)
				}
			}()

			// Run all overlay test suites
			t.Run("OverlayStatus", func(t *testing.T) {
				testOverlayStatus(t, ctx, adapter)
			})

			t.Run("VTEP", func(t *testing.T) {
				testVTEPOperations(t, ctx, adapter)
			})

			t.Run("VNI", func(t *testing.T) {
				testVNIOperations(t, ctx, adapter)
			})

			t.Run("Tunnel", func(t *testing.T) {
				testTunnelOperations(t, ctx, adapter)
			})

			t.Run("MAC", func(t *testing.T) {
				testMACOperations(t, ctx, adapter)
			})

			t.Run("Gateway", func(t *testing.T) {
				testGatewayOperations(t, ctx, adapter)
			})

			t.Run("BGP", func(t *testing.T) {
				testBGPOperations(t, ctx, adapter)
			})

			t.Run("IPAM", func(t *testing.T) {
				testIPAMOperations(t, ctx, adapter)
			})
		})
	}
}

// =============================================================================
// Adapter Factory
// =============================================================================

// getOverlayAdapters returns all available overlay protocol adapters.
func getOverlayAdapters() []OverlayCommands {
	return []OverlayCommands{
		NewOverlayCLIAdapter(),
		NewOverlayRESTAdapter(),
		NewOverlayGRPCAdapter(),
		NewOverlayQUICAdapter(),
		NewOverlayMCPAdapter(),
		NewOverlayUnixAdapter(),
	}
}

// =============================================================================
// Overlay Status Tests
// =============================================================================

func testOverlayStatus(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	t.Run("GetStatus", func(t *testing.T) {
		result, err := adapter.OverlayStatus(ctx)
		if err != nil {
			t.Fatalf("OverlayStatus failed: %v", err)
		}

		if result.NodeID == "" {
			t.Error("Expected non-empty NodeID")
		}

		if result.VXLANPort == 0 {
			t.Error("Expected non-zero VXLANPort")
		}
	})
}

// =============================================================================
// VTEP Tests
// =============================================================================

func testVTEPOperations(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	t.Run("ListVTEPs", func(t *testing.T) {
		testVTEPList(t, ctx, adapter)
	})

	t.Run("GetVTEP", func(t *testing.T) {
		testVTEPGet(t, ctx, adapter)
	})

	t.Run("GetVTEP_NotFound", func(t *testing.T) {
		testVTEPGetNotFound(t, ctx, adapter)
	})
}

func testVTEPList(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.VTEPList(ctx)
	if err != nil {
		t.Fatalf("VTEPList failed: %v", err)
	}

	// At minimum, we should have the local VTEP
	if result.TotalCount < 0 {
		t.Errorf("Expected non-negative TotalCount, got %d", result.TotalCount)
	}

	// Verify VTEP structure if any exist
	for _, vtep := range result.VTEPs {
		if vtep.NodeID == "" {
			t.Error("Expected non-empty NodeID in VTEP")
		}
	}
}

func testVTEPGet(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	// First list VTEPs to get a valid node ID
	listResult, err := adapter.VTEPList(ctx)
	if err != nil {
		t.Fatalf("VTEPList failed: %v", err)
	}

	if len(listResult.VTEPs) == 0 {
		t.Fatal("VTEPList returned no VTEPs: the overlay controller registers this node's VTEP when it starts " +
			"(pkg/sdn/overlay/controller.go, initializeComponents) and test/integration/config.yaml enables the overlay")
	}

	// Get the first VTEP
	nodeID := listResult.VTEPs[0].NodeID
	result, err := adapter.VTEPGet(ctx, nodeID)
	if err != nil {
		t.Fatalf("VTEPGet failed: %v", err)
	}

	if result.NodeID != nodeID {
		t.Errorf("Expected NodeID %s, got %s", nodeID, result.NodeID)
	}

	// VNIs should be a valid slice (even if empty)
	if result.VNIs == nil {
		t.Error("Expected non-nil VNIs slice")
	}
}

func testVTEPGetNotFound(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	_, err := adapter.VTEPGet(ctx, "non-existent-node-id-12345")
	if err == nil {
		t.Error("Expected error for non-existent VTEP")
	}
}

// =============================================================================
// VNI Tests
// =============================================================================

func testVNIOperations(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	t.Run("ListVNIs", func(t *testing.T) {
		testVNIList(t, ctx, adapter)
	})

	t.Run("CreateDeleteVNI", func(t *testing.T) {
		testVNICreateDelete(t, ctx, adapter)
	})

	t.Run("CreateVNI_InvalidParams", func(t *testing.T) {
		testVNICreateInvalidParams(t, ctx, adapter)
	})

	t.Run("DeleteVNI_NotFound", func(t *testing.T) {
		testVNIDeleteNotFound(t, ctx, adapter)
	})
}

func testVNIList(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.VNIList(ctx)
	if err != nil {
		t.Fatalf("VNIList failed: %v", err)
	}

	if result.TotalCount < 0 {
		t.Errorf("Expected non-negative TotalCount, got %d", result.TotalCount)
	}

	// Verify VNI structure if any exist
	for _, vni := range result.VNIs {
		if vni.VNI == 0 {
			t.Error("Expected non-zero VNI")
		}
	}
}

func testVNICreateDelete(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	// Generate unique VNI
	vni := generateUniqueVNI()
	opts := VNICreateOptions{
		VNI:  vni,
		VLAN: 100,
		Name: fmt.Sprintf("test-vni-%d", vni),
	}

	// Create VNI
	createResult, err := adapter.VNICreate(ctx, opts)
	if err != nil {
		t.Fatalf("VNICreate failed: %v", err)
	}

	if createResult.VNI != opts.VNI {
		t.Errorf("Expected VNI %d, got %d", opts.VNI, createResult.VNI)
	}

	if createResult.VLAN != opts.VLAN {
		t.Errorf("Expected VLAN %d, got %d", opts.VLAN, createResult.VLAN)
	}

	// Verify in list
	listResult, err := adapter.VNIList(ctx)
	if err != nil {
		t.Fatalf("VNIList failed: %v", err)
	}

	found := false
	for _, v := range listResult.VNIs {
		if v.VNI == opts.VNI {
			found = true
			break
		}
	}
	if !found {
		t.Error("Created VNI not found in list")
	}

	// Delete VNI
	deleteResult, err := adapter.VNIDelete(ctx, opts.VNI)
	if err != nil {
		t.Fatalf("VNIDelete failed: %v", err)
	}

	if !deleteResult.Deleted {
		t.Error("Expected Deleted to be true")
	}

	// Verify deleted from list
	listResult, err = adapter.VNIList(ctx)
	if err != nil {
		t.Fatalf("VNIList failed: %v", err)
	}

	for _, v := range listResult.VNIs {
		if v.VNI == opts.VNI {
			t.Error("Deleted VNI still found in list")
			break
		}
	}
}

func testVNICreateInvalidParams(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	// Try to create VNI with an invalid VNI value: past the 24-bit range.
	// (VNI 0 asks the controller to derive the environment's next VNI.)
	opts := VNICreateOptions{
		VNI:  1 << 24,
		VLAN: 100,
		Name: "invalid-vni",
	}

	_, err := adapter.VNICreate(ctx, opts)
	if err == nil {
		t.Error("Expected error for invalid VNI value")
		// Cleanup if it was somehow created
		_, cleanupErr := adapter.VNIDelete(ctx, 1<<24)
		if cleanupErr != nil {
			t.Logf("Cleanup error (expected): %v", cleanupErr)
		}
	}
}

func testVNIDeleteNotFound(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	// Try to delete a VNI that doesn't exist
	_, err := adapter.VNIDelete(ctx, 999999999)
	if err == nil {
		t.Log("Warning: VNIDelete for non-existent VNI did not return error")
	}
}

// =============================================================================
// Tunnel Tests
// =============================================================================

func testTunnelOperations(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	t.Run("ListTunnels", func(t *testing.T) {
		testTunnelList(t, ctx, adapter)
	})

	t.Run("ListTunnels_FilterByVNI", func(t *testing.T) {
		testTunnelListFilterByVNI(t, ctx, adapter)
	})
}

func testTunnelList(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.TunnelList(ctx, TunnelListOptions{})
	if err != nil {
		t.Fatalf("TunnelList failed: %v", err)
	}

	if result.TotalCount < 0 {
		t.Errorf("Expected non-negative TotalCount, got %d", result.TotalCount)
	}

	// Verify tunnel structure if any exist
	for _, tunnel := range result.Tunnels {
		if tunnel.VNI == 0 {
			t.Error("Expected non-zero VNI in tunnel")
		}
	}
}

func testTunnelListFilterByVNI(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	// First get all tunnels
	allResult, err := adapter.TunnelList(ctx, TunnelListOptions{})
	if err != nil {
		t.Fatalf("TunnelList failed: %v", err)
	}

	// Filter by the first tunnel's VNI. A single-node daemon has no remote
	// VTEP and so no tunnel; a fresh VNI then stands in, and the filter must
	// return nothing, because nothing carries it.
	vni := generateUniqueVNI()
	if len(allResult.Tunnels) > 0 {
		vni = allResult.Tunnels[0].VNI
	}
	want := 0
	for _, tunnel := range allResult.Tunnels {
		if tunnel.VNI == vni {
			want++
		}
	}

	filteredResult, err := adapter.TunnelList(ctx, TunnelListOptions{VNI: vni})
	if err != nil {
		t.Fatalf("TunnelList with filter failed: %v", err)
	}

	// The filter returns exactly the unfiltered tunnels with that VNI.
	if len(filteredResult.Tunnels) != want {
		t.Errorf("TunnelList VNI %d returned %d tunnels, want %d", vni, len(filteredResult.Tunnels), want)
	}
	for _, tunnel := range filteredResult.Tunnels {
		if tunnel.VNI != vni {
			t.Errorf("Expected VNI %d, got %d", vni, tunnel.VNI)
		}
	}
}

// =============================================================================
// MAC Tests
// =============================================================================

func testMACOperations(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	t.Run("ListMACs", func(t *testing.T) {
		testMACList(t, ctx, adapter)
	})

	t.Run("ListMACs_FilterByVNI", func(t *testing.T) {
		testMACListFilterByVNI(t, ctx, adapter)
	})

	t.Run("ForgetMAC_NotFound", func(t *testing.T) {
		testMACForgetNotFound(t, ctx, adapter)
	})
}

func testMACList(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.MACList(ctx, MACListOptions{})
	if err != nil {
		t.Fatalf("MACList failed: %v", err)
	}

	if result.TotalCount < 0 {
		t.Errorf("Expected non-negative TotalCount, got %d", result.TotalCount)
	}

	// Verify MAC structure if any exist
	for _, mac := range result.MACs {
		if mac.VNI == 0 {
			t.Error("Expected non-zero VNI in MAC entry")
		}
		if mac.Source == "" {
			t.Error("Expected non-empty Source in MAC entry")
		}
	}
}

func testMACListFilterByVNI(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	// First get all MACs
	allResult, err := adapter.MACList(ctx, MACListOptions{})
	if err != nil {
		t.Fatalf("MACList failed: %v", err)
	}

	// Filter by the first MAC's VNI. With no remote VTEP nothing is learned;
	// a fresh VNI then stands in, and the filter must return nothing.
	vni := generateUniqueVNI()
	if len(allResult.MACs) > 0 {
		vni = allResult.MACs[0].VNI
	}
	want := 0
	for _, mac := range allResult.MACs {
		if mac.VNI == vni {
			want++
		}
	}

	filteredResult, err := adapter.MACList(ctx, MACListOptions{VNI: vni})
	if err != nil {
		t.Fatalf("MACList with filter failed: %v", err)
	}

	// The filter returns exactly the unfiltered MACs with that VNI.
	if len(filteredResult.MACs) != want {
		t.Errorf("MACList VNI %d returned %d MACs, want %d", vni, len(filteredResult.MACs), want)
	}
	for _, mac := range filteredResult.MACs {
		if mac.VNI != vni {
			t.Errorf("Expected VNI %d, got %d", vni, mac.VNI)
		}
	}
}

func testMACForgetNotFound(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	// Try to forget a MAC that doesn't exist
	_, err := adapter.MACForget(ctx, "00:00:00:00:00:00", 999999)
	if err == nil {
		t.Log("Warning: MACForget for non-existent MAC did not return error")
	}
}

// =============================================================================
// Gateway Tests
// =============================================================================

// The gateway runs in gatewayd, and the platformd under test names no gatewayd
// socket: its configuration has no sdn.gateway.datapath-socket. Every gateway
// and BGP verb therefore answers the typed "not configured" refusal on every
// transport (docs/bgp/api.md §2, docs/gateway/engineering.md "BGP operator
// verbs in platformd"). A BGP verb asks for the admin role in the system tenant
// first, so a caller without it is refused for the role and never learns what
// the node lacks. TestGatewayBGPCLI covers the verbs with a gatewayd. These
// subtests pin that contract: a verb that succeeded, or failed any other way,
// is a regression.

func testGatewayOperations(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	t.Run("GetStatus", func(t *testing.T) {
		testGatewayStatus(t, ctx, adapter)
	})

	t.Run("SetMode", func(t *testing.T) {
		testGatewaySetMode(t, ctx, adapter)
	})

	t.Run("SetMode_InvalidModes", func(t *testing.T) {
		testGatewaySetModeInvalid(t, ctx, adapter)
	})
}

func testGatewayStatus(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.GatewayStatus(ctx)
	requireNotConfiguredOnPlatformd(t, "GatewayStatus", result, err)
}

func testGatewaySetMode(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.GatewaySetMode(ctx, GatewayModeOptions{Modes: []string{"overlay"}})
	requireNotConfiguredOnPlatformd(t, "GatewaySetMode", result, err)
}

func testGatewaySetModeInvalid(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.GatewaySetMode(ctx, GatewayModeOptions{Modes: []string{"invalid-mode-xyz"}})
	if err == nil {
		t.Fatalf("GatewaySetMode with an undefined mode succeeded: %+v", result)
	}
}

// =============================================================================
// BGP Tests
// =============================================================================

func testBGPOperations(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	t.Run("GetStatus", func(t *testing.T) {
		testBGPStatus(t, ctx, adapter)
	})

	t.Run("ListPeers", func(t *testing.T) {
		testBGPPeers(t, ctx, adapter)
	})

	t.Run("ListPrefixes", func(t *testing.T) {
		testBGPPrefixes(t, ctx, adapter)
	})

	t.Run("AnnounceWithdrawPrefix", func(t *testing.T) {
		testBGPAnnounceWithdraw(t, ctx, adapter)
	})

	t.Run("AnnouncePrefix_InvalidPrefix", func(t *testing.T) {
		testBGPAnnounceInvalidPrefix(t, ctx, adapter)
	})

	t.Run("WithdrawPrefix_InvalidPrefix", func(t *testing.T) {
		testBGPWithdrawInvalidPrefix(t, ctx, adapter)
	})
}

func testBGPStatus(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.BGPStatus(ctx)
	requireBGPRefusal(t, "BGPStatus", result, err)
}

func testBGPPeers(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.BGPPeers(ctx)
	requireBGPRefusal(t, "BGPPeers", result, err)
}

func testBGPPrefixes(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.BGPPrefixes(ctx)
	requireBGPRefusal(t, "BGPPrefixes", result, err)
}

func testBGPAnnounceWithdraw(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	// A well-formed request passes validation and reaches the missing
	// speaker. TEST-NET-1 (RFC 5737) never conflicts with real routing.
	testPrefix := "192.0.2.0/24"

	announced, err := adapter.BGPAnnounce(ctx, BGPAnnounceOptions{
		Prefix:  testPrefix,
		NextHop: "198.51.100.1",
	})
	requireBGPRefusal(t, "BGPAnnounce", announced, err)

	withdrawn, err := adapter.BGPWithdraw(ctx, testPrefix)
	requireBGPRefusal(t, "BGPWithdraw", withdrawn, err)
}

func testBGPAnnounceInvalidPrefix(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	announced, err := adapter.BGPAnnounce(ctx, BGPAnnounceOptions{
		Prefix:  "invalid-prefix",
		NextHop: "198.51.100.1",
	})
	requireInvalidBGPPrefixRefusal(t, "BGPAnnounce", announced, err)
}

func testBGPWithdrawInvalidPrefix(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	withdrawn, err := adapter.BGPWithdraw(ctx, "invalid-prefix")
	requireInvalidBGPPrefixRefusal(t, "BGPWithdraw", withdrawn, err)
}

// TestOverlayBGP_AnotherTenantIsRefused holds every BGP verb to a permission
// refusal for a caller that is not the platform's operator: the holder of
// another tenant's certificate, the only one of the harness without the admin
// role in the system tenant. A malformed prefix is refused for the caller too,
// not for the prefix.
func TestOverlayBGP_AnotherTenantIsRefused(t *testing.T) {
	ctx, cancel := LongRunningTestContext()
	defer cancel()

	restAdapter := NewOverlayRESTAdapter()
	restAdapter.client = helpers.NewTenantHTTPClient(60 * time.Second)

	quicAdapter := NewOverlayQUICAdapter()
	quicAdapter.tlsConfig = helpers.TenantQUICTLSConfig()
	if err := quicAdapter.Setup(ctx); err != nil {
		t.Fatalf("QUIC setup: %v", err)
	}
	defer func() {
		if err := quicAdapter.Teardown(); err != nil {
			t.Logf("Warning: QUIC teardown failed: %v", err)
		}
	}()

	// Setup of the gRPC adapter dials with the admin certificate, so the
	// connection is made here.
	grpcAdapter := NewOverlayGRPCAdapter()
	conn, err := grpc.NewClient(grpcAdapter.endpoint,
		grpc.WithTransportCredentials(credentials.NewTLS(helpers.TenantTLSConfig())))
	if err != nil {
		t.Fatalf("gRPC setup: %v", err)
	}
	grpcAdapter.conn = conn
	grpcAdapter.gatewayClient = platformv1.NewGatewayServiceClient(conn)
	defer func() {
		if err := grpcAdapter.Teardown(); err != nil {
			t.Logf("Warning: gRPC teardown failed: %v", err)
		}
	}()

	for _, adapter := range []OverlayCommands{restAdapter, grpcAdapter, quicAdapter} {
		t.Run(adapter.Name(), func(t *testing.T) {
			status, err := adapter.BGPStatus(ctx)
			requireBGPPermissionRefusal(t, "BGPStatus", status, err)
			peers, err := adapter.BGPPeers(ctx)
			requireBGPPermissionRefusal(t, "BGPPeers", peers, err)
			prefixes, err := adapter.BGPPrefixes(ctx)
			requireBGPPermissionRefusal(t, "BGPPrefixes", prefixes, err)
			for _, prefix := range []string{"192.0.2.0/24", "invalid-prefix"} {
				announced, err := adapter.BGPAnnounce(ctx, BGPAnnounceOptions{Prefix: prefix, NextHop: "198.51.100.1"})
				requireBGPPermissionRefusal(t, "BGPAnnounce "+prefix, announced, err)
				withdrawn, err := adapter.BGPWithdraw(ctx, prefix)
				requireBGPPermissionRefusal(t, "BGPWithdraw "+prefix, withdrawn, err)
			}
		})
	}
}

// =============================================================================
// IPAM Tests
// =============================================================================

func testIPAMOperations(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	t.Run("ListPools", func(t *testing.T) {
		testIPAMPoolList(t, ctx, adapter)
	})

	t.Run("CreateDeletePool", func(t *testing.T) {
		testIPAMPoolCreateDelete(t, ctx, adapter)
	})

	t.Run("AllocateRelease", func(t *testing.T) {
		testIPAMAllocateRelease(t, ctx, adapter)
	})

	t.Run("ListAllocations", func(t *testing.T) {
		testIPAMListAllocations(t, ctx, adapter)
	})

	t.Run("AllocateFromNonExistentPool", func(t *testing.T) {
		testIPAMAllocateFromNonExistentPool(t, ctx, adapter)
	})

	t.Run("ReleaseNonExistentIP", func(t *testing.T) {
		testIPAMReleaseNonExistent(t, ctx, adapter)
	})
}

func testIPAMPoolList(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.IPAMPoolList(ctx)
	if err != nil {
		t.Fatalf("IPAMPoolList failed: %v", err)
	}

	if result.TotalCount < 0 {
		t.Errorf("Expected non-negative TotalCount, got %d", result.TotalCount)
	}

	// Verify pool structure if any exist
	for _, pool := range result.Pools {
		if pool.ID == "" {
			t.Error("Expected non-empty pool ID")
		}
		if pool.CIDR == "" {
			t.Error("Expected non-empty CIDR in pool")
		}
		if pool.TotalIPs <= 0 {
			t.Error("Expected positive TotalIPs in pool")
		}
	}
}

func testIPAMPoolCreateDelete(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	// Create a test pool
	poolName := generateUniquePoolName()
	poolCIDR := nextTestPoolCIDR()
	createOpts := IPAMPoolCreateOptions{
		Name:          poolName,
		CIDR:          poolCIDR.String(),
		Gateway:       poolCIDR.Addr().Next().String(),
		LeaseDuration: 24 * time.Hour,
	}

	createResult, err := adapter.IPAMPoolCreate(ctx, createOpts)
	if err != nil {
		t.Fatalf("IPAMPoolCreate failed: %v", err)
	}

	if createResult.ID == "" {
		t.Error("Expected non-empty pool ID")
	}

	if createResult.Name != createOpts.Name {
		t.Errorf("Expected name %s, got %s", createOpts.Name, createResult.Name)
	}

	if createResult.CIDR != createOpts.CIDR {
		t.Errorf("Expected CIDR %s, got %s", createOpts.CIDR, createResult.CIDR)
	}

	// Verify in list
	listResult, err := adapter.IPAMPoolList(ctx)
	if err != nil {
		t.Fatalf("IPAMPoolList failed: %v", err)
	}

	found := false
	for _, pool := range listResult.Pools {
		if pool.ID == createResult.ID {
			found = true
			break
		}
	}
	if !found {
		t.Error("Created pool not found in list")
	}

	// Delete pool
	deleteResult, err := adapter.IPAMPoolDelete(ctx, createResult.ID)
	if err != nil {
		t.Fatalf("IPAMPoolDelete failed: %v", err)
	}

	if !deleteResult.Deleted {
		t.Error("Expected Deleted to be true")
	}

	// Verify deleted from list
	listResult, err = adapter.IPAMPoolList(ctx)
	if err != nil {
		t.Fatalf("IPAMPoolList failed: %v", err)
	}

	for _, pool := range listResult.Pools {
		if pool.ID == createResult.ID {
			t.Error("Deleted pool still found in list")
			break
		}
	}
}

func testIPAMAllocateRelease(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	// The test owns its pool. It used to borrow whatever pool happened to
	// exist and skip when none did -- and on a fresh daemon none does, so
	// allocate and release were skipped on every transport and never ran
	// (#730).
	poolCIDR := nextTestPoolCIDR()
	pool, err := adapter.IPAMPoolCreate(ctx, IPAMPoolCreateOptions{
		Name:    generateUniquePoolName(),
		CIDR:    poolCIDR.String(),
		Gateway: poolCIDR.Addr().Next().String(),
	})
	if err != nil {
		t.Fatalf("IPAMPoolCreate failed: %v", err)
	}
	t.Cleanup(func() {
		if _, err := adapter.IPAMPoolDelete(context.Background(), pool.ID); err != nil {
			t.Errorf("IPAMPoolDelete(%s) failed: %v", pool.ID, err)
		}
	})
	poolID := pool.ID

	// Allocate an IP
	allocOpts := IPAMAllocateOptions{
		PoolID:   poolID,
		DeviceID: "test-device-001",
		Hostname: "test-host",
	}

	allocResult, err := adapter.IPAMAllocate(ctx, allocOpts)
	if err != nil {
		t.Fatalf("IPAMAllocate failed: %v", err)
	}

	if !allocResult.IP.IsValid() {
		t.Error("Expected valid IP address")
	}

	if allocResult.PoolID != poolID {
		t.Errorf("Expected PoolID %s, got %s", poolID, allocResult.PoolID)
	}

	if allocResult.DeviceID != allocOpts.DeviceID {
		t.Errorf("Expected DeviceID %s, got %s", allocOpts.DeviceID, allocResult.DeviceID)
	}

	// Verify in allocations list
	listResult, err := adapter.IPAMList(ctx, IPAMListOptions{PoolID: poolID})
	if err != nil {
		t.Fatalf("IPAMList failed: %v", err)
	}

	found := false
	for _, alloc := range listResult.Allocations {
		if alloc.IP == allocResult.IP && alloc.PoolID == poolID {
			found = true
			break
		}
	}
	if !found {
		t.Error("Allocated IP not found in allocations list")
	}

	// Release the IP
	releaseResult, err := adapter.IPAMRelease(ctx, allocResult.IP.String())
	if err != nil {
		t.Fatalf("IPAMRelease failed: %v", err)
	}

	if !releaseResult.Released {
		t.Error("Expected Released to be true")
	}

	// Verify removed from allocations list
	listResult, err = adapter.IPAMList(ctx, IPAMListOptions{PoolID: poolID})
	if err != nil {
		t.Fatalf("IPAMList failed: %v", err)
	}

	for _, alloc := range listResult.Allocations {
		if alloc.IP == allocResult.IP && alloc.PoolID == poolID {
			t.Error("Released IP still found in allocations list")
			break
		}
	}
}

func testIPAMListAllocations(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	result, err := adapter.IPAMList(ctx, IPAMListOptions{})
	if err != nil {
		t.Fatalf("IPAMList failed: %v", err)
	}

	if result.TotalCount < 0 {
		t.Errorf("Expected non-negative TotalCount, got %d", result.TotalCount)
	}

	// Verify allocation structure if any exist
	for _, alloc := range result.Allocations {
		if !alloc.IP.IsValid() {
			t.Error("Expected valid IP in allocation")
		}
		if alloc.PoolID == "" {
			t.Error("Expected non-empty PoolID in allocation")
		}
	}
}

func testIPAMAllocateFromNonExistentPool(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	_, err := adapter.IPAMAllocate(ctx, IPAMAllocateOptions{
		PoolID:   "non-existent-pool-12345",
		DeviceID: "test-device",
		Hostname: "test-host",
	})
	if err == nil {
		t.Error("Expected error for non-existent pool")
	}
}

func testIPAMReleaseNonExistent(t *testing.T, ctx context.Context, adapter OverlayCommands) {
	_, err := adapter.IPAMRelease(ctx, "203.0.113.255")
	if err == nil {
		t.Log("Warning: IPAMRelease for non-existent IP did not return error")
	}
}

// =============================================================================
// Protocol-Specific Tests
// =============================================================================

// TestOverlayCLIOperations tests overlay operations specifically via CLI.
func TestOverlayCLIOperations(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	defer cancel()

	adapter := NewOverlayCLIAdapter()
	helpers.RequireAdapterSetup(t, "sdn", "CLI", adapter.Setup(ctx))
	defer func() {
		if err := adapter.Teardown(); err != nil {
			t.Logf("Teardown error: %v", err)
		}
	}()

	testOverlayStatus(t, ctx, adapter)
	testVTEPOperations(t, ctx, adapter)
	testVNIOperations(t, ctx, adapter)
}

// TestOverlayRESTOperations tests overlay operations specifically via REST.
func TestOverlayRESTOperations(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	defer cancel()

	adapter := NewOverlayRESTAdapter()
	helpers.RequireAdapterSetup(t, "sdn", "REST", adapter.Setup(ctx))
	defer func() {
		if err := adapter.Teardown(); err != nil {
			t.Logf("Teardown error: %v", err)
		}
	}()

	testOverlayStatus(t, ctx, adapter)
	testVTEPOperations(t, ctx, adapter)
	testVNIOperations(t, ctx, adapter)
}

// TestOverlayGRPCOperations tests overlay operations specifically via gRPC.
func TestOverlayGRPCOperations(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	defer cancel()

	adapter := NewOverlayGRPCAdapter()
	helpers.RequireAdapterSetup(t, "sdn", "gRPC", adapter.Setup(ctx))
	defer func() {
		if err := adapter.Teardown(); err != nil {
			t.Logf("Teardown error: %v", err)
		}
	}()

	testOverlayStatus(t, ctx, adapter)
	testVTEPOperations(t, ctx, adapter)
	testVNIOperations(t, ctx, adapter)
}

// TestOverlayQUICOperations tests overlay operations specifically via QUIC.
func TestOverlayQUICOperations(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	defer cancel()

	adapter := NewOverlayQUICAdapter()
	helpers.RequireAdapterSetup(t, "sdn", "QUIC", adapter.Setup(ctx))
	defer func() {
		if err := adapter.Teardown(); err != nil {
			t.Logf("Teardown error: %v", err)
		}
	}()

	testOverlayStatus(t, ctx, adapter)
	testVTEPOperations(t, ctx, adapter)
	testVNIOperations(t, ctx, adapter)
}

// TestOverlayMCPOperations tests overlay operations specifically via MCP.
func TestOverlayMCPOperations(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	defer cancel()

	adapter := NewOverlayMCPAdapter()
	helpers.RequireAdapterSetup(t, "sdn", "MCP", adapter.Setup(ctx))
	defer func() {
		if err := adapter.Teardown(); err != nil {
			t.Logf("Teardown error: %v", err)
		}
	}()

	testOverlayStatus(t, ctx, adapter)
	testVTEPOperations(t, ctx, adapter)
	testVNIOperations(t, ctx, adapter)
}

// TestOverlayUnixOperations tests overlay operations specifically via Unix socket.
func TestOverlayUnixOperations(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	defer cancel()

	adapter := NewOverlayUnixAdapter()
	helpers.RequireAdapterSetup(t, "sdn", "Unix", adapter.Setup(ctx))
	defer func() {
		if err := adapter.Teardown(); err != nil {
			t.Logf("Teardown error: %v", err)
		}
	}()

	testOverlayStatus(t, ctx, adapter)
	testVTEPOperations(t, ctx, adapter)
	testVNIOperations(t, ctx, adapter)
}

// =============================================================================
// Error Handling Tests
// =============================================================================

// TestOverlayErrorHandling tests error handling across protocols.
func TestOverlayErrorHandling(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	defer cancel()

	adapters := []OverlayCommands{
		NewOverlayCLIAdapter(),
		NewOverlayRESTAdapter(),
		NewOverlayGRPCAdapter(),
	}

	gate := helpers.NewAdapterGate(t, "sdn", helpers.AdapterNames(adapters)...)
	for _, adapter := range adapters {
		adapter := adapter
		t.Run(adapter.Name()+"/GetNonExistentVTEP", func(t *testing.T) {
			gate.RequireSetup(t, adapter.Name(), adapter.Setup(ctx))
			defer func() {
				if err := adapter.Teardown(); err != nil {
					t.Logf("Teardown error: %v", err)
				}
			}()

			_, err := adapter.VTEPGet(ctx, "non-existent-vtep-id-12345")
			if err == nil {
				t.Error("Expected error for non-existent VTEP")
			}
		})

		t.Run(adapter.Name()+"/DeleteNonExistentVNI", func(t *testing.T) {
			gate.RequireSetup(t, adapter.Name(), adapter.Setup(ctx))
			defer func() {
				if err := adapter.Teardown(); err != nil {
					t.Logf("Teardown error: %v", err)
				}
			}()

			_, err := adapter.VNIDelete(ctx, 999999999)
			if err == nil {
				t.Log("Note: VNIDelete for non-existent VNI did not return error")
			}
		})
	}
}

// =============================================================================
// Stress Tests
// =============================================================================

// TestOverlayStressOperations performs stress testing of overlay operations.
func TestOverlayStressOperations(t *testing.T) {
	ctx, cancel := LongRunningTestContext()
	defer cancel()

	adapter := NewOverlayRESTAdapter()
	helpers.RequireAdapterSetup(t, "sdn", "REST", adapter.Setup(ctx))
	defer func() {
		if err := adapter.Teardown(); err != nil {
			t.Logf("Teardown error: %v", err)
		}
	}()

	// Create multiple VNIs concurrently
	numVNIs := 5
	vnis := make([]uint32, numVNIs)
	errors := make(chan error, numVNIs)

	for i := 0; i < numVNIs; i++ {
		go func(index int) {
			vni := generateUniqueVNI()
			opts := VNICreateOptions{
				VNI:  vni,
				VLAN: uint16(100 + index),
				Name: fmt.Sprintf("stress-test-vni-%d", vni),
			}

			result, err := adapter.VNICreate(ctx, opts)
			if err != nil {
				errors <- err
				return
			}
			vnis[index] = result.VNI
			errors <- nil
		}(i)
	}

	// Wait for all creations
	for i := 0; i < numVNIs; i++ {
		if err := <-errors; err != nil {
			t.Logf("VNI creation error: %v", err)
		}
	}

	// Cleanup
	for _, vni := range vnis {
		if vni != 0 {
			if _, err := adapter.VNIDelete(ctx, vni); err != nil {
				t.Logf("Warning: failed to delete VNI %d: %v", vni, err)
			}
		}
	}
}

// =============================================================================
// Helper Functions
// =============================================================================

// platformdNotConfiguredRefusals are the messages each transport carries for
// a gateway or BGP verb on a platformd that names no gatewayd socket.
var platformdNotConfiguredRefusals = []string{
	"gateway not configured on this node",     // gRPC, Unix, CLI, MCP
	"BGP speaker not configured on this node", // gRPC, Unix, CLI, MCP
	"gateway feature not configured",          // QUIC, REST
}

// isNotConfiguredOnPlatformd reports whether err is the typed refusal of a
// gateway or BGP verb on a node that reaches no gateway.
func isNotConfiguredOnPlatformd(err error) bool {
	msg := err.Error()
	for _, refusal := range platformdNotConfiguredRefusals {
		if strings.Contains(msg, refusal) {
			return true
		}
	}
	return false
}

// requireNotConfiguredOnPlatformd fails unless the gateway or BGP verb op was
// refused as not configured, the documented answer of platformd
// (docs/bgp/api.md §2).
func requireNotConfiguredOnPlatformd(t *testing.T, op string, result any, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s succeeded on platformd, which hosts no gateway runtime or BGP speaker (#65): %+v", op, result)
	}
	if !isNotConfiguredOnPlatformd(err) {
		t.Fatalf("%s: want the not-configured refusal, got: %v", op, err)
	}
}

// bgpRoleRefusal is the message every transport carries for a BGP verb of a
// system-tenant caller whose stored user lacks the admin role.
const bgpRoleRefusal = "needs the admin role in the system tenant"

// bgpPrefixRefusal is how platformd words the refusal of a prefix that does not
// parse. The prefix the tests send, "invalid-prefix", does not contain it.
const bgpPrefixRefusal = "invalid prefix: "

// requireBGPRefusal fails unless the well-formed BGP verb op of the platform's
// operator was refused as not configured. Every adapter of the suite is the
// operator. The CLI and Unix adapters dial platformd's Unix socket without a
// token and are admitted on their peer credentials. The others present the
// harness's admin certificate, whose common name is the username of the admin
// that IAM's first boot stores in the system tenant with the admin role;
// platformd resolves that role to its ID and finds it among the user's roles.
func requireBGPRefusal(t *testing.T, op string, result any, err error) {
	t.Helper()
	requireNotConfiguredOnPlatformd(t, op, result, err)
	requireRefusalCode(t, op, err, codes.Unavailable)
}

// requireBGPPermissionRefusal fails unless the BGP verb op, of a caller that is
// not the platform's operator, was refused with PermissionDenied (403 over
// REST).
func requireBGPPermissionRefusal(t *testing.T, op string, result any, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s succeeded for a caller without the admin role: %+v", op, result)
	}
	if isNotConfiguredOnPlatformd(err) {
		t.Fatalf("%s: want the caller refused before the speaker is looked for, got: %v", op, err)
	}
	if got, carried := refusalCode(err); !carried || got != codes.PermissionDenied {
		t.Fatalf("%s: refused with %s, want %s: %v", op, got, codes.PermissionDenied, err)
	}
}

// requireInvalidBGPPrefixRefusal fails unless the write verb op, sent by the
// operator with a malformed prefix, was refused for the prefix. The gateway
// service asks for the role before it reads the prefix, and reads the prefix
// before it looks for a speaker.
func requireInvalidBGPPrefixRefusal(t *testing.T, op string, result any, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s with an invalid prefix succeeded: %+v", op, result)
	}
	if isNotConfiguredOnPlatformd(err) || strings.Contains(err.Error(), bgpRoleRefusal) {
		t.Fatalf("%s with an invalid prefix: want an invalid-prefix refusal, got: %v", op, err)
	}
	requireRefusalCode(t, op, err, codes.InvalidArgument)
	var cliErr ErrCLIExecutionFailed
	if errors.As(err, &cliErr) && !strings.Contains(cliErr.Stderr, bgpPrefixRefusal) {
		t.Fatalf("%s with an invalid prefix: platformctl's stderr does not say %q: %v", op, bgpPrefixRefusal, err)
	}
}

// requireRefusalCode fails unless err carries the status code want. Only the
// CLI may carry none: its refusal is the text platformctl printed, which the
// caller checks.
func requireRefusalCode(t *testing.T, op string, err error, want codes.Code) {
	t.Helper()
	got, carried := refusalCode(err)
	var cliErr ErrCLIExecutionFailed
	if !carried && errors.As(err, &cliErr) {
		return
	}
	if !carried || got != want {
		t.Fatalf("%s: refused with %s (carried: %t), want %s: %v", op, got, carried, want, err)
	}
}

// refusalCode is the status code the transport of err carried, as a gRPC code,
// and whether it carried one. A transport status the BGP refusals do not use
// is codes.Unknown.
func refusalCode(err error) (codes.Code, bool) {
	var (
		restErr ErrOverlayRESTRequestFailed
		quicErr ErrQUICOverlayRequestFailed
		mcpErr  ErrMCPOverlayToolCallFailed
	)
	switch {
	case errors.As(err, &restErr):
		switch restErr.StatusCode {
		case http.StatusForbidden:
			return codes.PermissionDenied, true
		case http.StatusBadRequest:
			return codes.InvalidArgument, true
		case http.StatusServiceUnavailable:
			return codes.Unavailable, true
		}
		return codes.Unknown, true
	case errors.As(err, &quicErr):
		switch quicErr.Status {
		case quicwire.StatusPermissionDenied:
			return codes.PermissionDenied, true
		case quicwire.StatusInvalidArgument:
			return codes.InvalidArgument, true
		case quicwire.StatusUnavailable:
			return codes.Unavailable, true
		}
		return codes.Unknown, true
	case errors.As(err, &mcpErr):
		return mcpwire.ClassForCode(mcpErr.Code), true
	}
	if st, ok := status.FromError(err); ok {
		return st.Code(), true
	}
	return codes.Unknown, false
}

// generateUniqueVNI generates a unique VNI for testing.
// integrationEnvironment is sdn.environment.id in test/integration/config.yaml:
// the daemon only accepts VNIs of its own environment's block.
const integrationEnvironment = 4

func generateUniqueVNI() uint32 {
	// A timestamp-derived overlay network number inside the environment's
	// block: VNI = E*100000 + n, n in 1-99999.
	n := uint32(time.Now().UnixNano()%int64(netplan.MaxNetworksPerEnvironment)) + 1
	vni, err := netplan.VNI(integrationEnvironment, n)
	if err != nil {
		panic(err) // n is in range by construction
	}
	return vni
}

// testPoolSeq numbers the pools the overlay IPAM tests create.
var testPoolSeq atomic.Uint32

// nextTestPoolCIDR returns a /24 no other pool in this run holds. The
// transports run in parallel against one daemon, and pools may not overlap:
// with a fixed CIDR every transport but the first was refused "pool already
// exists" (#730).
func nextTestPoolCIDR() netip.Prefix {
	return testPoolCIDR(testPoolSeq.Add(1))
}

// testPoolCIDR returns the n-th test pool, a /24 of the benchmark range
// 198.18.0.0/15 (RFC 2544).
func testPoolCIDR(n uint32) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 19, byte(n), 0}), 24)
}

// generateUniquePoolName generates a unique pool name for testing.
func generateUniquePoolName() string {
	now := time.Now()
	return fmt.Sprintf("test-pool-%s-%09d", now.Format("20060102150405"), now.Nanosecond())
}
