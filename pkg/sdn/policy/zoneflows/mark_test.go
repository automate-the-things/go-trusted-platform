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

package zoneflows

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// markRules returns the table 0 rules by their match, which must be unique:
// the switch keeps one flow per match and priority.
func markRules(t *testing.T, flows []FlowRule) map[string]FlowRule {
	t.Helper()
	marks := map[string]FlowRule{}
	for _, f := range flows {
		if f.Table != 0 {
			continue
		}
		require.NotContains(t, marks, f.Match)
		marks[f.Match] = f
	}
	return marks
}

// TestZoneMark_EveryTaggedFrameIsMarked: each zone with a VLAN has one flow in
// table 0 that matches the tag alone, whatever the frame carries, and goes on
// where the pipeline's miss goes.
func TestZoneMark_EveryTaggedFrameIsMarked(t *testing.T) {
	cfg, ctZones := statefulTestConfig("deny")

	// A zone without a conntrack zone is marked; one without a VLAN has no
	// tag to match.
	cfg.Zones = append(cfg.Zones,
		zone.ZoneConfig{Name: zone.ZoneStorage},
		zone.ZoneConfig{Name: zone.Zone("no-network")},
		zone.ZoneConfig{Name: zone.Zone("no-vlan")},
		zone.ZoneConfig{Name: zone.Zone("last-vlan")},
	)
	cfg.NetworksByZone[zone.ZoneStorage] = NetworkSummary{VLAN: 300, Subnet: "203.0.113.0/24"}
	cfg.NetworksByZone[zone.Zone("no-vlan")] = NetworkSummary{Subnet: "203.0.113.0/24"}
	cfg.NetworksByZone[zone.Zone("last-vlan")] = NetworkSummary{VLAN: 4094}

	want := map[string]FlowRule{}
	for _, vlan := range []int{100, 200, 300, 4094} {
		match := fmt.Sprintf("dl_vlan=%d", vlan)
		want[match] = FlowRule{Table: 0, Priority: 1, Match: match,
			Actions: fmt.Sprintf("load:0x%x->NXM_NX_PKT_MARK[],goto_table:10", vlan)}
	}
	assert.Equal(t, want, markRules(t, CompileStatefulMatrixRules(cfg, ctZones)))
}

// TestZoneMark_TheWholeFieldIsWritten: the load covers all 32 bits, so a mark
// the packet came with does not survive in any bit, and the value is the VLAN
// with every other named bit clear.
func TestZoneMark_TheWholeFieldIsWritten(t *testing.T) {
	assert.Zero(t, MarkZoneMask&MarkReply)
	assert.Zero(t, MarkZoneMask&MarkNoZone)
	assert.Zero(t, MarkReply&MarkNoZone)

	cfg, ctZones := statefulTestConfig("deny")
	marks := markRules(t, CompileStatefulMatrixRules(cfg, ctZones))
	require.Len(t, marks, 2)
	for _, f := range marks {
		var value uint32
		var table int
		// An empty bit range is the whole field.
		n, err := fmt.Sscanf(f.Actions, "load:0x%x->NXM_NX_PKT_MARK[],goto_table:%d", &value, &table)
		require.NoError(t, err, f.Actions)
		require.Equal(t, 2, n)
		assert.NotZero(t, value&MarkZoneMask, "zero is the gateway's own packet")
		assert.Zero(t, value&^MarkZoneMask)
	}
}
