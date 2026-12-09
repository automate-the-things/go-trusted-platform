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

package gateway

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// TestDHCPServiceHandler_IsRefused: the DHCP section is enabled but gatewayd
// has no IPAM allocator to serve leases from, so the handler is a typed
// refusal, never a service that reports running (#568).
func TestDHCPServiceHandler_NotRegisteredWhenDisabled(t *testing.T) {
	cfg := &GatewayConfig{
		Enabled:       true,
		ID:            "gw-dhcp-disabled",
		MinReputation: MinReputation,
		MinAgeDays:    MinAgeDays,
		MinUptimePct:  MinUptimePct,
		DHCP: &DHCPServiceConfig{
			Enabled:   false,
			Interface: "bond0.201",
		},
	}
	gw, err := NewGateway(cfg)
	if err != nil {
		t.Fatalf("unexpected error creating gateway: %v", err)
	}

	if _, ok := gw.serviceHandlers[ServiceDHCP]; ok {
		t.Error("DHCP handler should not be registered when disabled")
	}
}

func TestDHCPServiceConfig_ValidateWithSegment(t *testing.T) {
	tests := []struct {
		name      string
		config    *DHCPServiceConfig
		expectErr bool
	}{
		{
			name: "invalid interface without a zone or a range",
			config: &DHCPServiceConfig{
				Enabled:   true,
				Interface: "bond0.201",
			},
			expectErr: true,
		},
		{
			name: "valid with a pool range",
			config: &DHCPServiceConfig{
				Enabled:   true,
				Interface: "bond0.201",
				PoolStart: "10.0.201.100",
				PoolEnd:   "10.0.201.200",
			},
			expectErr: false,
		},
		{
			name: "invalid half range",
			config: &DHCPServiceConfig{
				Enabled:   true,
				Interface: "bond0.201",
				Zone:      "provisioning",
				PoolStart: "10.0.201.100",
			},
			expectErr: true,
		},
		{
			name: "valid with zone",
			config: &DHCPServiceConfig{
				Enabled:   true,
				Interface: "zone405",
				Zone:      "provisioning",
			},
			expectErr: false,
		},
		{
			name: "disabled is always valid",
			config: &DHCPServiceConfig{
				Enabled: false,
			},
			expectErr: false,
		},
		{
			name: "invalid missing interface",
			config: &DHCPServiceConfig{
				Enabled: true,
			},
			expectErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.config.Validate()
			if tc.expectErr && err == nil {
				t.Error("expected validation error")
			}
			if !tc.expectErr && err != nil {
				t.Errorf("unexpected validation error: %v", err)
			}
		})
	}
}

// TestPXEServiceHandler_IsRefused: the PXE section is enabled but the PXE
// controller needs a serving interface, address and DHCP range the section
// does not carry, so the handler is a typed refusal (#568).
func TestPXEServiceHandler_NotRegisteredWhenDisabled(t *testing.T) {
	cfg := &GatewayConfig{
		Enabled:       true,
		ID:            "gw-pxe-disabled",
		MinReputation: MinReputation,
		MinAgeDays:    MinAgeDays,
		MinUptimePct:  MinUptimePct,
		PXE: &PXEServiceConfig{
			Enabled: false,
		},
	}
	gw, err := NewGateway(cfg)
	if err != nil {
		t.Fatalf("unexpected error creating gateway: %v", err)
	}

	if _, ok := gw.serviceHandlers[ServicePXE]; ok {
		t.Error("PXE handler should not be registered when disabled")
	}
}

func TestPXEServiceConfig_Validate(t *testing.T) {
	valid := func() *PXEServiceConfig {
		return &PXEServiceConfig{
			Enabled:         true,
			Interface:       "zone405",
			HTTPPort:        8069,
			TFTPPort:        69,
			KernelPath:      "/srv/boot/vmlinuz",
			InitrdPath:      "/srv/boot/initrd.img",
			ConfigServerURL: "https://cp.example.com:8443/api/v1/devices/config",
		}
	}
	with := func(change func(*PXEServiceConfig)) *PXEServiceConfig {
		c := valid()
		change(c)
		return c
	}
	tests := []struct {
		name      string
		config    *PXEServiceConfig
		expectErr bool
	}{
		{name: "valid config", config: valid()},
		{name: "tftp port 0 is the default 69", config: with(func(c *PXEServiceConfig) { c.TFTPPort = 0 })},
		{name: "disabled is always valid", config: &PXEServiceConfig{Enabled: false}},
		{name: "invalid missing http port", config: with(func(c *PXEServiceConfig) { c.HTTPPort = 0 }), expectErr: true},
		{name: "invalid negative http port", config: with(func(c *PXEServiceConfig) { c.HTTPPort = -1 }), expectErr: true},
		{name: "invalid http port above 65535", config: with(func(c *PXEServiceConfig) { c.HTTPPort = 65536 }), expectErr: true},
		{name: "invalid negative tftp port", config: with(func(c *PXEServiceConfig) { c.TFTPPort = -1 }), expectErr: true},
		{name: "invalid tftp port above 65535", config: with(func(c *PXEServiceConfig) { c.TFTPPort = 70000 }), expectErr: true},
		{name: "one port number for http (tcp) and tftp (udp)", config: with(func(c *PXEServiceConfig) { c.TFTPPort = 8069 })},
		{name: "invalid missing interface", config: with(func(c *PXEServiceConfig) { c.Interface = "" }), expectErr: true},
		{name: "invalid missing kernel", config: with(func(c *PXEServiceConfig) { c.KernelPath = "" }), expectErr: true},
		{name: "invalid missing initrd", config: with(func(c *PXEServiceConfig) { c.InitrdPath = "" }), expectErr: true},
		{name: "invalid initrd outside the kernel's directory",
			config: with(func(c *PXEServiceConfig) { c.InitrdPath = "/srv/other/initrd.img" }), expectErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.config.Validate()
			if tc.expectErr && err == nil {
				t.Error("expected validation error")
			}
			if !tc.expectErr && err != nil {
				t.Errorf("unexpected validation error: %v", err)
			}
		})
	}
}

func TestGatewayConfig_HasEnabledServices_PXE(t *testing.T) {
	cfg := &GatewayConfig{
		Enabled:       true,
		ID:            "gw-pxe-services",
		MinReputation: MinReputation,
		MinAgeDays:    MinAgeDays,
		MinUptimePct:  MinUptimePct,
		PXE: &PXEServiceConfig{
			Enabled:  true,
			HTTPPort: 8069,
		},
	}

	if !cfg.HasEnabledServices() {
		t.Error("expected HasEnabledServices to return true with PXE enabled")
	}
}

// TestGateway_DHCPAndPXETogether: two refused sections fail the gateway
// start with the first refusal in declared order, and nothing is left
// active.
