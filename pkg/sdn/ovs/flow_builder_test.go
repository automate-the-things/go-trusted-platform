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

package ovs

import (
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestFlowMatchBuilderEdgeCases tests edge cases in FlowMatchBuilder
func TestFlowMatchBuilderEdgeCases(t *testing.T) {
	t.Run("builder with maximum values", func(t *testing.T) {
		builder := NewFlowMatchBuilder().
			InPort("65535").
			NWProto(255).
			TPSrc(65535).
			TPDst(65535).
			VLANTag(4095)

		result := builder.Build()
		assert.Contains(t, result, "in_port=65535")
		assert.Contains(t, result, "nw_proto=255")
		assert.Contains(t, result, "tp_src=65535")
		assert.Contains(t, result, "tp_dst=65535")
		assert.Contains(t, result, "dl_vlan=4095")
	})

	t.Run("builder with special characters in strings", func(t *testing.T) {
		builder := NewFlowMatchBuilder().
			DLSrc("ff:ff:ff:ff:ff:ff").
			NWSrc("255.255.255.255")

		result := builder.Build()
		assert.Contains(t, result, "dl_src=ff:ff:ff:ff:ff:ff")
		assert.Contains(t, result, "nw_src=255.255.255.255")
	})
}

// TestFlowActionBuilderEdgeCases tests edge cases in FlowActionBuilder
func TestFlowActionBuilderEdgeCases(t *testing.T) {
	t.Run("builder with all special actions", func(t *testing.T) {
		builder := NewFlowActionBuilder().
			Drop().
			Normal().
			Flood()

		// Note: Multiple actions, but drop doesn't prevent others in builder
		result := builder.Build()
		assert.Contains(t, result, "drop")
		assert.Contains(t, result, "NORMAL")
		assert.Contains(t, result, "FLOOD")
	})

	t.Run("builder with maximum VLAN value", func(t *testing.T) {
		builder := NewFlowActionBuilder().ModVLAN(4095)
		result := builder.Build()
		assert.Equal(t, "mod_vlan_vid:4095", result)
	})

	t.Run("builder with large table resubmit", func(t *testing.T) {
		builder := NewFlowActionBuilder().Resubmit(255)
		result := builder.Build()
		assert.Equal(t, "resubmit(,255)", result)
	})

	t.Run("builder with special MAC addresses", func(t *testing.T) {
		builder := NewFlowActionBuilder().
			SetDLSrc("ff:ff:ff:ff:ff:ff").
			SetDLDst("00:00:00:00:00:00")

		result := builder.Build()
		assert.Contains(t, result, "mod_dl_src:ff:ff:ff:ff:ff:ff")
		assert.Contains(t, result, "mod_dl_dst:00:00:00:00:00:00")
	})

	t.Run("builder with special IP addresses", func(t *testing.T) {
		builder := NewFlowActionBuilder().
			SetNWSrc("0.0.0.0").
			SetNWDst("255.255.255.255")

		result := builder.Build()
		assert.Contains(t, result, "mod_nw_src:0.0.0.0")
		assert.Contains(t, result, "mod_nw_dst:255.255.255.255")
	})
}

// TestConcurrentFlowBuilders tests thread safety of builders
func TestConcurrentFlowBuilders(t *testing.T) {
	t.Run("concurrent match builder creation", func(t *testing.T) {
		var wg sync.WaitGroup
		iterations := 50

		for i := 0; i < iterations; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				builder := NewFlowMatchBuilder()
				builder.InPort(fmt.Sprintf("%d", id))
				builder.DLType("0x0800")
				_ = builder.Build()
			}(i)
		}

		wg.Wait()
	})

	t.Run("concurrent action builder creation", func(t *testing.T) {
		var wg sync.WaitGroup
		iterations := 50

		for i := 0; i < iterations; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				builder := NewFlowActionBuilder()
				builder.Output(fmt.Sprintf("%d", id))
				builder.Normal()
				_ = builder.Build()
			}(i)
		}

		wg.Wait()
	})
}
