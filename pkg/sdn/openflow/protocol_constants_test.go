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

package openflow

import (
	"testing"
)

// TestConstants_FlowModFlags tests flow mod flag constants
func TestConstants_FlowModFlags(t *testing.T) {
	tests := []struct {
		name  string
		value uint16
		want  uint16
	}{
		{"OFPFFSendFlowRem", OFPFFSendFlowRem, 1 << 0},
		{"OFPFFCheckOverlap", OFPFFCheckOverlap, 1 << 1},
		{"OFPFFResetCounts", OFPFFResetCounts, 1 << 2},
		{"OFPFFNoPktCounts", OFPFFNoPktCounts, 1 << 3},
		{"OFPFFNoBytCounts", OFPFFNoBytCounts, 1 << 4},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.value != tt.want {
				t.Errorf("%s = %d, want %d", tt.name, tt.value, tt.want)
			}
		})
	}
}

// TestConstants_MultipartTypes tests multipart request/reply type constants
func TestConstants_MultipartTypes(t *testing.T) {
	tests := []struct {
		name  string
		value uint16
		want  uint16
	}{
		{"OFPMPDesc", OFPMPDesc, 0},
		{"OFPMPFlow", OFPMPFlow, 1},
		{"OFPMPAggregate", OFPMPAggregate, 2},
		{"OFPMPTable", OFPMPTable, 3},
		{"OFPMPPortStats", OFPMPPortStats, 4},
		{"OFPMPQueue", OFPMPQueue, 5},
		{"OFPMPGroup", OFPMPGroup, 6},
		{"OFPMPGroupDesc", OFPMPGroupDesc, 7},
		{"OFPMPGroupFeatures", OFPMPGroupFeatures, 8},
		{"OFPMPMeter", OFPMPMeter, 9},
		{"OFPMPMeterConfig", OFPMPMeterConfig, 10},
		{"OFPMPMeterFeatures", OFPMPMeterFeatures, 11},
		{"OFPMPTableFeatures", OFPMPTableFeatures, 12},
		{"OFPMPPortDesc", OFPMPPortDesc, 13},
		{"OFPMPExperimenter", OFPMPExperimenter, 65535},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.value != tt.want {
				t.Errorf("%s = %d, want %d", tt.name, tt.value, tt.want)
			}
		})
	}
}

// TestConstants_TableNumbers tests table number constants
func TestConstants_TableNumbers(t *testing.T) {
	tests := []struct {
		name  string
		value uint8
		want  uint8
	}{
		{"OFPTTMax", OFPTTMax, 0xfe},
		{"OFPTTAll", OFPTTAll, 0xff},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.value != tt.want {
				t.Errorf("%s = 0x%02x, want 0x%02x", tt.name, tt.value, tt.want)
			}
		})
	}
}
