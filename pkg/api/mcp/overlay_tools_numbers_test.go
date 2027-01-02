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
	"testing"
)

// overlayNumberRecorder reports the VNI or the VLAN each overlay call carries.
type overlayNumberRecorder struct {
	*mockServiceProvider
	vni  func(value interface{})
	vlan func(value interface{})
}

func (p *overlayNumberRecorder) OverlayVNICreate(_ context.Context, vni uint32, vlan uint16, _ string) (interface{}, error) {
	p.vni(vni)
	p.vlan(vlan)
	return map[string]interface{}{}, nil
}

func (p *overlayNumberRecorder) OverlayVNIDelete(_ context.Context, vni uint32) error {
	p.vni(vni)
	return nil
}

func (p *overlayNumberRecorder) OverlayTunnelList(_ context.Context, vni uint32) ([]interface{}, error) {
	p.vni(vni)
	return nil, nil
}

func (p *overlayNumberRecorder) OverlayTunnelStats(_ context.Context, _ string, vni uint32) (interface{}, error) {
	p.vni(vni)
	return map[string]interface{}{}, nil
}

func (p *overlayNumberRecorder) OverlayMACList(_ context.Context, vni uint32) ([]interface{}, error) {
	p.vni(vni)
	return nil, nil
}

func (p *overlayNumberRecorder) OverlayMACForget(_ context.Context, _ string, vni uint32) error {
	p.vni(vni)
	return nil
}

func TestOverlayToolsNumberArguments(t *testing.T) {
	ignore := func(interface{}) {}
	const aboveVNI = float64(1 << 24)

	t.Run("vni", func(t *testing.T) {
		runNumberArgCases(t, func(record func(interface{})) *ToolRegistry {
			return NewToolRegistry(&overlayNumberRecorder{newMockServiceProvider(), record, ignore}, newTestLogger())
		}, []numberArgCase{
			{tool: "overlay_vni_create", arg: "vni", above: aboveVNI, missingErr: ErrOverlayVNIRequired},
			{tool: "overlay_vni_delete", arg: "vni", above: aboveVNI, missingErr: ErrOverlayVNIRequired},
			{tool: "overlay_tunnel_list", arg: "vni", above: aboveVNI, missing: "0"},
			{tool: "overlay_tunnel_stats", arg: "vni", args: map[string]interface{}{"remote_vtep": "192.0.2.7"}, above: aboveVNI, missing: "0"},
			{tool: "overlay_mac_list", arg: "vni", above: aboveVNI, missing: "0"},
			{tool: "overlay_mac_forget", arg: "vni", args: map[string]interface{}{"mac": "02:00:00:00:00:07"}, above: aboveVNI, missingErr: ErrOverlayVNIRequired},
		})
	})
	t.Run("vlan", func(t *testing.T) {
		runNumberArgCases(t, func(record func(interface{})) *ToolRegistry {
			return NewToolRegistry(&overlayNumberRecorder{newMockServiceProvider(), ignore, record}, newTestLogger())
		}, []numberArgCase{
			{tool: "overlay_vni_create", arg: "vlan", args: map[string]interface{}{"vni": float64(100)}, above: float64(4095), missing: "0"},
		})
	})
}
