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
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseMatchStringInvalidFormats tests parseMatchString error handling
func TestParseMatchStringInvalidFormats(t *testing.T) {
	t.Run("parseMatchString with invalid nw_src CIDR", func(t *testing.T) {
		match := openflow.NewMatch()
		err := parseMatchString(match, "nw_src=198.51.100.0/invalid")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid nw_src CIDR")
	})

	t.Run("parseMatchString with invalid nw_dst CIDR", func(t *testing.T) {
		match := openflow.NewMatch()
		err := parseMatchString(match, "nw_dst=192.0.2.0/invalid")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid nw_dst CIDR")
	})

	t.Run("parseMatchString with invalid nw_src IP", func(t *testing.T) {
		match := openflow.NewMatch()
		err := parseMatchString(match, "nw_src=not.an.ip")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid nw_src")
	})

	t.Run("parseMatchString with invalid nw_dst IP", func(t *testing.T) {
		match := openflow.NewMatch()
		err := parseMatchString(match, "nw_dst=not.valid.ip")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid nw_dst")
	})

	t.Run("parseMatchString with invalid dl_vlan", func(t *testing.T) {
		match := openflow.NewMatch()
		err := parseMatchString(match, "dl_vlan=invalid")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid dl_vlan")
	})

	t.Run("parseMatchString with invalid nw_proto", func(t *testing.T) {
		match := openflow.NewMatch()
		err := parseMatchString(match, "nw_proto=invalid")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid nw_proto")
	})

	t.Run("parseMatchString with UDP protocol ports", func(t *testing.T) {
		match := openflow.NewMatch()
		// nw_proto=17 is UDP
		err := parseMatchString(match, "nw_proto=17,tp_src=53,tp_dst=5353")
		require.NoError(t, err)
	})
}

// TestParseActionsStringInvalidFormats tests parseActionsString error handling
func TestParseActionsStringInvalidFormats(t *testing.T) {
	t.Run("parseActionsString with invalid mod_vlan_vid", func(t *testing.T) {
		_, err := parseActionsString("mod_vlan_vid:invalid")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid VLAN ID")
	})

	t.Run("parseActionsString with invalid mod_dl_src MAC", func(t *testing.T) {
		_, err := parseActionsString("mod_dl_src:invalid-mac")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid MAC")
	})

	t.Run("parseActionsString with invalid mod_dl_dst MAC", func(t *testing.T) {
		_, err := parseActionsString("mod_dl_dst:invalid-mac")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid MAC")
	})

	t.Run("parseActionsString with invalid mod_nw_src IP", func(t *testing.T) {
		_, err := parseActionsString("mod_nw_src:invalid-ip")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid IP")
	})

	t.Run("parseActionsString with invalid mod_nw_dst IP", func(t *testing.T) {
		_, err := parseActionsString("mod_nw_dst:invalid-ip")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid IP")
	})

	t.Run("parseActionsString with ALL action", func(t *testing.T) {
		actions, err := parseActionsString("ALL")
		require.NoError(t, err)
		assert.Len(t, actions, 1)
	})

	t.Run("parseActionsString with CONTROLLER action", func(t *testing.T) {
		actions, err := parseActionsString("CONTROLLER")
		require.NoError(t, err)
		assert.Len(t, actions, 1)
	})

	t.Run("parseActionsString with LOCAL action", func(t *testing.T) {
		actions, err := parseActionsString("LOCAL")
		require.NoError(t, err)
		assert.Len(t, actions, 1)
	})

	t.Run("parseActionsString with IN_PORT action", func(t *testing.T) {
		actions, err := parseActionsString("IN_PORT")
		require.NoError(t, err)
		assert.Len(t, actions, 1)
	})

	t.Run("parseActionsString with strip_vlan lowercase", func(t *testing.T) {
		actions, err := parseActionsString("STRIP_VLAN")
		require.NoError(t, err)
		assert.Len(t, actions, 1)
	})
}

// TestConvertToOpenFlowInvalidActions tests convertToOpenFlow with invalid actions
func TestConvertToOpenFlowInvalidActions(t *testing.T) {
	t.Run("convertToOpenFlow with invalid actions", func(t *testing.T) {
		flow := &FlowMod{
			Table:   0,
			Actions: "output:invalid-port",
		}

		_, err := convertToOpenFlow(flow)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse actions")
	})

	t.Run("convertToOpenFlow with invalid match", func(t *testing.T) {
		flow := &FlowMod{
			Table: 0,
			Match: "in_port=invalid",
		}

		_, err := convertToOpenFlow(flow)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse match")
	})
}

// TestParseMatchStringEdgeCases tests edge cases in parseMatchString
func TestParseMatchStringEdgeCases(t *testing.T) {
	t.Run("empty parts after split", func(t *testing.T) {
		match := openflow.NewMatch()
		// Multiple commas create empty parts
		err := parseMatchString(match, "in_port=1,,,dl_type=0x0800,,")
		assert.NoError(t, err)
	})

	t.Run("a bare word that is not a protocol keyword is refused", func(t *testing.T) {
		match := openflow.NewMatch()
		err := parseMatchString(match, "invalidpair,in_port=1")
		require.Error(t, err, "a dropped field would install a broader flow than written")
		assert.Contains(t, err.Error(), "unsupported match field: invalidpair")
	})

	t.Run("an unknown key is refused", func(t *testing.T) {
		match := openflow.NewMatch()
		err := parseMatchString(match, "key=value=extra,in_port=1")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported match field: key")
	})

	t.Run("whitespace in values", func(t *testing.T) {
		match := openflow.NewMatch()
		err := parseMatchString(match, "in_port = 1 , dl_type = 0x0800")
		assert.NoError(t, err)
	})
}

// TestParseActionsStringEdgeCases tests edge cases in parseActionsString
func TestParseActionsStringEdgeCases(t *testing.T) {
	t.Run("empty parts after split", func(t *testing.T) {
		actions, err := parseActionsString("output:1,,,NORMAL,,")
		assert.NoError(t, err)
		assert.Len(t, actions, 2) // Only valid actions
	})

	t.Run("whitespace in actions", func(t *testing.T) {
		actions, err := parseActionsString(" output:1 , NORMAL , output:2 ")
		assert.NoError(t, err)
		assert.Len(t, actions, 3)
	})

	t.Run("an unknown action is refused", func(t *testing.T) {
		_, err := parseActionsString("unknown_action,output:1")
		require.Error(t, err, "a dropped action would install a flow that does less than written")
		assert.Contains(t, err.Error(), "unsupported action: unknown_action")
	})

	t.Run("action with prefix but invalid value", func(t *testing.T) {
		_, err := parseActionsString("output:abc")
		assert.Error(t, err)
	})
}

// TestConvertToOpenFlowEdgeCases tests edge cases in convertToOpenFlow
func TestConvertToOpenFlowEdgeCases(t *testing.T) {
	t.Run("flow with empty cookie string", func(t *testing.T) {
		flow := &FlowMod{
			Cookie: "",
		}
		ofFlow, err := convertToOpenFlow(flow)
		assert.NoError(t, err)
		assert.Equal(t, uint64(0), ofFlow.Cookie)
	})

	t.Run("flow with invalid cookie format", func(t *testing.T) {
		flow := &FlowMod{
			Cookie: "invalid-cookie",
		}
		// A cookie is how a flow's owner deletes it; installing the flow
		// with cookie 0 instead would strand it.
		_, err := convertToOpenFlow(flow)
		var invalid *ErrInvalidCookie
		require.ErrorAs(t, err, &invalid)
		assert.Equal(t, "invalid-cookie", invalid.Cookie)
	})

	t.Run("flow with empty match string", func(t *testing.T) {
		flow := &FlowMod{
			Match: "",
		}
		ofFlow, err := convertToOpenFlow(flow)
		assert.NoError(t, err)
		assert.NotNil(t, ofFlow.Match)
	})

	t.Run("flow with empty actions string", func(t *testing.T) {
		flow := &FlowMod{
			Actions: "",
		}
		ofFlow, err := convertToOpenFlow(flow)
		assert.NoError(t, err)
		assert.Empty(t, ofFlow.Instructions)
	})

	t.Run("flow with actions that return empty list", func(t *testing.T) {
		flow := &FlowMod{
			Actions: "drop",
		}
		ofFlow, err := convertToOpenFlow(flow)
		assert.NoError(t, err)
		assert.Empty(t, ofFlow.Instructions) // drop returns empty actions
	})
}

// TestParseCookieEdgeCases tests edge cases in parseCookie
func TestParseCookieEdgeCases(t *testing.T) {
	t.Run("max uint64 value", func(t *testing.T) {
		cookie, err := parseCookie("18446744073709551615")
		assert.NoError(t, err)
		assert.Equal(t, uint64(18446744073709551615), cookie)
	})

	t.Run("max hex value", func(t *testing.T) {
		cookie, err := parseCookie("0xFFFFFFFFFFFFFFFF")
		assert.NoError(t, err)
		assert.Equal(t, uint64(0xFFFFFFFFFFFFFFFF), cookie)
	})

	t.Run("zero value", func(t *testing.T) {
		cookie, err := parseCookie("0")
		assert.NoError(t, err)
		assert.Equal(t, uint64(0), cookie)
	})

	t.Run("hex zero", func(t *testing.T) {
		cookie, err := parseCookie("0x0")
		assert.NoError(t, err)
		assert.Equal(t, uint64(0), cookie)
	})
}

// TestParseHexOrDecimalEdgeCases tests edge cases in parseHexOrDecimal
func TestParseHexOrDecimalEdgeCases(t *testing.T) {
	t.Run("whitespace trimming", func(t *testing.T) {
		val, err := parseHexOrDecimal("  0x100  ")
		assert.NoError(t, err)
		assert.Equal(t, uint64(256), val)
	})

	t.Run("uppercase X", func(t *testing.T) {
		val, err := parseHexOrDecimal("0X100")
		assert.NoError(t, err)
		assert.Equal(t, uint64(256), val)
	})

	t.Run("mixed case hex digits", func(t *testing.T) {
		val, err := parseHexOrDecimal("0xAbCdEf")
		assert.NoError(t, err)
		assert.Equal(t, uint64(0xABCDEF), val)
	})
}

// TestComplexFlowConversions tests complex flow conversion scenarios
func TestComplexFlowConversions(t *testing.T) {
	t.Run("flow with all fields populated", func(t *testing.T) {
		flow := &FlowMod{
			Table:       255,
			Priority:    65535,
			Match:       "in_port=1,dl_src=aa:bb:cc:dd:ee:ff,dl_dst=11:22:33:44:55:66,dl_type=0x0800,dl_vlan=100,nw_src=198.51.100.1,nw_dst=192.0.2.1,nw_proto=6,tp_src=80,tp_dst=443",
			Actions:     "mod_vlan_vid:200,mod_dl_src:ff:ee:dd:cc:bb:aa,mod_dl_dst:66:55:44:33:22:11,mod_nw_src:203.0.113.1,mod_nw_dst:198.18.0.1,output:2",
			Cookie:      "0xFEDCBA9876543210",
			IdleTimeout: 3600,
			HardTimeout: 7200,
		}

		ofFlow, err := convertToOpenFlow(flow)
		require.NoError(t, err)
		assert.Equal(t, uint8(255), ofFlow.TableID)
		assert.Equal(t, uint16(65535), ofFlow.Priority)
		assert.Equal(t, uint16(3600), ofFlow.IdleTimeout)
		assert.Equal(t, uint16(7200), ofFlow.HardTimeout)
		assert.Equal(t, uint64(0xFEDCBA9876543210), ofFlow.Cookie)
		assert.NotNil(t, ofFlow.Match)
		assert.NotEmpty(t, ofFlow.Instructions)
	})

	t.Run("flow with minimal fields", func(t *testing.T) {
		flow := &FlowMod{
			Table:    0,
			Priority: 0,
		}

		ofFlow, err := convertToOpenFlow(flow)
		require.NoError(t, err)
		assert.Equal(t, uint8(0), ofFlow.TableID)
		assert.Equal(t, uint16(0), ofFlow.Priority)
		assert.Equal(t, uint64(0), ofFlow.Cookie)
	})
}
