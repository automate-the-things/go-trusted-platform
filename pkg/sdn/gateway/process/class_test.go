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

//go:build linux

package process

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// TestClassTable_FHRPRunsInTheDatapath: the VRRP speaker opens raw sockets
// (CAP_NET_RAW) and programs the virtual addresses over netlink
// (CAP_NET_ADMIN), which only the datapath process keeps.
func TestClassTable_FHRPRunsInTheDatapath(t *testing.T) {
	def, err := DefinitionForService(gateway.ServiceFHRP)
	require.NoError(t, err)
	assert.Equal(t, "datapath", def.Name)
	assert.Equal(t, ClassKernel, def.Class)
}

// TestClassTable_DatapathKeepsTheFHRPInventory: the supervisor lays out
// fhrp/ for the datapath child and hands it fhrp/vips.json, the record
// the sweep of removed groups' VIPs deletes from.
func TestClassTable_DatapathKeepsTheFHRPInventory(t *testing.T) {
	def, err := DefinitionForService(gateway.ServiceFHRP)
	if err != nil {
		t.Fatalf("DefinitionForService: %v", err)
	}
	if def.StateDir != "fhrp" || !slices.Equal(def.StateFiles, []string{"vips.json"}) {
		t.Fatalf("datapath state = %q %v, want fhrp [vips.json]", def.StateDir, def.StateFiles)
	}
}

// A group may name a tunnel interface: the datapath starts tunnels before
// fhrp, and ServicesFor keeps that order (Codex #1716 P1).
func TestClassTable_DatapathStartsTunnelsBeforeFHRP(t *testing.T) {
	def, err := DefinitionForService(gateway.ServiceFHRP)
	require.NoError(t, err)
	assert.Less(t, slices.Index(def.Services, gateway.ServiceTunnels), slices.Index(def.Services, gateway.ServiceFHRP))
	require.GreaterOrEqual(t, slices.Index(def.Services, gateway.ServiceTunnels), 0)

	got := def.ServicesFor([]string{gateway.ServiceFHRP, gateway.ServiceTunnels})
	assert.Less(t, slices.Index(got, gateway.ServiceTunnels), slices.Index(got, gateway.ServiceFHRP), "ServicesFor order: %v", got)
	require.GreaterOrEqual(t, slices.Index(got, gateway.ServiceTunnels), 0)
}

// Slice 12 of #2610 (supervisor.md (b)): hostfw leaves the datapath for a
// kernel-class process of its own that keeps CAP_NET_ADMIN alone. It
// replaces one nftables table over netlink, so it opens AF_UNIX for its IPC
// and AF_NETLINK and nothing else; it reconciles no section of the desired
// document and keeps no state directory.
func TestClassTable_HostFWRunsAlone(t *testing.T) {
	def, err := DefinitionForService(gateway.ServiceHostFW)
	require.NoError(t, err)
	assert.Equal(t, gateway.ServiceHostFW, def.Name)
	assert.Equal(t, ClassKernel, def.Class)
	assert.Equal(t, []string{gateway.ServiceHostFW}, def.Services)
	assert.Equal(t, []uintptr{unix.CAP_NET_ADMIN}, def.Capabilities)
	assert.ElementsMatch(t, []uint32{unix.AF_UNIX, unix.AF_NETLINK}, def.AddressFamilies)
	assert.True(t, def.Supervised)
	assert.False(t, def.Unprivileged, "a kernel-class process stays root with its bounded capability")
	assert.False(t, def.ReconcilesDesired, "the desired document has no hostfw section")
	assert.Empty(t, def.StateDir)
	assert.Empty(t, def.Follows)

	// No lower than the share of the datapath's limits it had: one of the
	// eight services the datapath hosted.
	datapath, err := DefinitionByName("datapath")
	require.NoError(t, err)
	assert.GreaterOrEqual(t, def.MemoryMax, datapath.MemoryMax/8)
	assert.NotEmpty(t, def.CPUMax)
}

// TestClassTable_RibHoldsNetAdminAlone: the one writer of kernel routes is
// a kernel-class process with CAP_NET_ADMIN and no other capability, and it
// opens AF_UNIX for its IPC and AF_NETLINK and nothing else, so it has no
// socket on the network to parse from.
func TestClassTable_RibHoldsNetAdminAlone(t *testing.T) {
	def, err := DefinitionForService(gateway.ServiceRIB)
	require.NoError(t, err)
	assert.Equal(t, RIBProcess, def.Name)
	assert.Equal(t, ClassKernel, def.Class)
	assert.Equal(t, []string{gateway.ServiceRIB}, def.Services)
	assert.Equal(t, []uintptr{unix.CAP_NET_ADMIN}, def.Capabilities)
	assert.ElementsMatch(t, []uint32{unix.AF_UNIX, unix.AF_NETLINK}, def.AddressFamilies)
	assert.True(t, def.Supervised)
	assert.False(t, def.Unprivileged, "a kernel-class process stays root with its bounded capability")
	assert.False(t, def.ReconcilesDesired, "its routes come from the producers, not the desired document")
	assert.Empty(t, def.StateDir)

	program := seccompProgram(filterTable, def)
	for _, family := range []uint32{unix.AF_INET, unix.AF_INET6, unix.AF_PACKET} {
		assert.NotEqual(t, int(seccompAllow), evaluate(t, program, filterTable.arch, filterTable.socket, family),
			"rib opens a socket of family %d", family)
	}
}

// TestClassTable_WhichProcessHasACleanupStep: the four processes that leave
// state in the kernel which must not outlive them have a clean-up step.
// hostfw has none by design: its rules stay, so a node whose host filter is
// down keeps filtering.
func TestClassTable_WhichProcessHasACleanupStep(t *testing.T) {
	var with []string
	for _, def := range Definitions() {
		if def.HasCleanup {
			with = append(with, def.Name)
		}
	}
	assert.ElementsMatch(t, []string{"datapath", RIBProcess, WireGuardProcess, "vpn"}, with)
}

// TestClassTable_ProcessHostsOneProducer: rib tells producers apart by the
// connection's process, so a process hosts at most one producer, each
// producer runs in one process, and rib admits exactly those processes.
func TestClassTable_ProcessHostsOneProducer(t *testing.T) {
	hosts := map[rib.Producer]string{}
	var admitted []string
	for _, def := range Definitions() {
		var hosted []rib.Producer
		for _, service := range def.Services {
			if producer, ok := gateway.RouteProducer(service); ok {
				hosted = append(hosted, producer)
			}
		}
		require.LessOrEqual(t, len(hosted), 1, "process %q hosts producers %v", def.Name, hosted)
		producer, ok := def.Producer()
		require.Equal(t, len(hosted) == 1, ok, "process %q", def.Name)
		if !ok {
			assert.Empty(t, producer)
			continue
		}
		assert.Equal(t, hosted[0], producer)
		assert.NotContains(t, hosts, producer, "a second process hosts it")
		hosts[producer] = def.Name
		admitted = append(admitted, def.Name)
	}
	assert.Equal(t, map[rib.Producer]string{rib.Tunnels: "datapath", rib.BGP: "routing"}, hosts)

	def, err := DefinitionByName(RIBProcess)
	require.NoError(t, err)
	assert.ElementsMatch(t, admitted, def.Admits)
}

// nat64 and tunnels stay in the datapath until what keeps them there moves
// (docs/plans/2610.md, slice 12 build note): platformd reaches nat64 only on
// the datapath socket, and fhrp groups naming a tunnel interface need tunnels
// started first in the same process.
func TestClassTable_DatapathHostsTheServicesThatNeedIt(t *testing.T) {
	datapath, err := DefinitionByName("datapath")
	require.NoError(t, err)
	assert.Equal(t, []string{
		gateway.ServiceFirewall,
		gateway.ServiceNAT,
		gateway.ServiceLoadBalancer,
		gateway.ServiceNAT64,
		gateway.ServiceTunnels,
		gateway.ServiceFHRP,
		gateway.ServiceOverlay,
	}, datapath.Services)
	assert.NotContains(t, datapath.Services, gateway.ServiceHostFW)
}

// The datapath hosts the FHRP speaker, whose announcer sends the IPv4
// takeover's gratuitous ARP over AF_PACKET; no other process may open it.
func TestClassTable_DatapathOpensAFPacket(t *testing.T) {
	def, err := DefinitionForService(gateway.ServiceFHRP)
	require.NoError(t, err)
	assert.Contains(t, def.AddressFamilies, uint32(unix.AF_PACKET))
	program := seccompProgram(filterTable, def)
	assert.Equal(t, int(seccompAllow), evaluate(t, program, filterTable.arch, filterTable.socket, unix.AF_PACKET),
		"the announcer's AF_PACKET socket is allowed")
	for _, other := range Definitions() {
		if other.Name == def.Name {
			continue
		}
		assert.NotContainsf(t, other.AddressFamilies, uint32(unix.AF_PACKET), "process %q", other.Name)
	}
}
