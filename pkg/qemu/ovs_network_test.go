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

package qemu

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netlink"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
)

func TestNewOVSNetwork_NilConfig(t *testing.T) {
	n, err := NewOVSNetwork(nil, nil)
	assert.Nil(t, n)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidConfiguration)
}

func TestNewOVSNetwork_OVSNotEnabled(t *testing.T) {
	config := &Config{
		OVS: nil, // OVS not enabled
	}

	n, err := NewOVSNetwork(config, nil)
	assert.Nil(t, n)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidOVSConfig)
}

func TestNewOVSNetwork_OVSDisabled(t *testing.T) {
	config := &Config{
		OVS: &OVSConfig{
			Enable: false,
		},
	}

	n, err := NewOVSNetwork(config, nil)
	assert.Nil(t, n)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidOVSConfig)
}

func TestNewOVSNetwork_SocketNotFound(t *testing.T) {
	config := &Config{
		OVS: &OVSConfig{
			Enable:     true,
			SocketPath: "/nonexistent/socket.sock",
		},
	}

	n, err := NewOVSNetwork(config, nil)
	assert.Nil(t, n)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrOVSNotAvailable)
}

func TestValidateOVSConfig_NilConfig(t *testing.T) {
	err := ValidateOVSConfig(nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidOVSConfig)
}

func TestValidateOVSConfig_OVSNotEnabled(t *testing.T) {
	config := &Config{
		OVS: nil,
	}

	err := ValidateOVSConfig(config)
	assert.NoError(t, err) // No error when OVS is not enabled
}

func TestValidateOVSConfig_ValidConfig(t *testing.T) {
	config := &Config{
		OVS: &OVSConfig{
			Enable:     true,
			BridgeName: "test-br",
			VLAN:       100,
			VLANMode:   "access",
		},
	}

	err := ValidateOVSConfig(config)
	assert.NoError(t, err)
}

func TestValidateOVSConfig_InvalidVLAN(t *testing.T) {
	config := &Config{
		OVS: &OVSConfig{
			Enable: true,
			VLAN:   5000, // Invalid: > 4094
		},
	}

	err := ValidateOVSConfig(config)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidOVSConfig)
}

func TestValidateOVSConfig_InvalidTrunkVLAN(t *testing.T) {
	config := &Config{
		OVS: &OVSConfig{
			Enable: true,
			Trunks: []uint16{100, 200, 5000}, // 5000 is invalid
		},
	}

	err := ValidateOVSConfig(config)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidOVSConfig)
}

func TestValidateOVSConfig_InvalidVLANMode(t *testing.T) {
	config := &Config{
		OVS: &OVSConfig{
			Enable:   true,
			VLANMode: "invalid-mode",
		},
	}

	err := ValidateOVSConfig(config)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidOVSConfig)
}

func TestValidateOVSConfig_ValidVLANModes(t *testing.T) {
	validModes := []string{"access", "trunk", "native-tagged"}

	for _, mode := range validModes {
		t.Run(mode, func(t *testing.T) {
			config := &Config{
				OVS: &OVSConfig{
					Enable:   true,
					VLANMode: mode,
				},
			}

			err := ValidateOVSConfig(config)
			assert.NoError(t, err)
		})
	}
}

func TestValidateOVSConfig_InvalidQoSMaxRate(t *testing.T) {
	config := &Config{
		OVS: &OVSConfig{
			Enable: true,
			QoS: &OVSQoSConfig{
				MaxRate: -100,
			},
		},
	}

	err := ValidateOVSConfig(config)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidOVSConfig)
}

func TestValidateOVSConfig_InvalidQoSMinRate(t *testing.T) {
	config := &Config{
		OVS: &OVSConfig{
			Enable: true,
			QoS: &OVSQoSConfig{
				MinRate: -100,
			},
		},
	}

	err := ValidateOVSConfig(config)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidOVSConfig)
}

func TestValidateOVSConfig_InvalidQoSBurst(t *testing.T) {
	config := &Config{
		OVS: &OVSConfig{
			Enable: true,
			QoS: &OVSQoSConfig{
				Burst: -100,
			},
		},
	}

	err := ValidateOVSConfig(config)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidOVSConfig)
}

func TestValidateOVSConfig_InvalidQoSPriority(t *testing.T) {
	tests := []struct {
		name     string
		priority int
		wantErr  bool
	}{
		{"negative", -1, true},
		{"zero", 0, false},
		{"valid", 5, false},
		{"max_valid", 7, false},
		{"too_high", 8, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				OVS: &OVSConfig{
					Enable: true,
					QoS: &OVSQoSConfig{
						Priority: tt.priority,
					},
				},
			}

			err := ValidateOVSConfig(config)
			if tt.wantErr {
				assert.Error(t, err)
				assert.ErrorIs(t, err, ErrInvalidOVSConfig)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateOVSConfig_ValidQoS(t *testing.T) {
	config := &Config{
		OVS: &OVSConfig{
			Enable: true,
			QoS: &OVSQoSConfig{
				MaxRate:  1000000000, // 1 Gbps
				MinRate:  100000000,  // 100 Mbps
				Burst:    1000000,    // 1 MB
				Priority: 5,
			},
		},
	}

	err := ValidateOVSConfig(config)
	assert.NoError(t, err)
}

func TestOVSNetwork_GenerateTAPName_WithPortName(t *testing.T) {
	n := &OVSNetwork{
		config: &Config{
			OVS: &OVSConfig{
				Enable:   true,
				PortName: "my-custom-tap",
			},
		},
	}

	name := n.generateTAPName()
	assert.Equal(t, "my-custom-tap", name)
}

func TestOVSNetwork_GenerateTAPName_AutoGenerated(t *testing.T) {
	n := &OVSNetwork{
		config: &Config{
			OVS: &OVSConfig{
				Enable: true,
			},
		},
	}

	name := n.generateTAPName()
	assert.Regexp(t, `^qemu-[0-9a-f]{8}$`, name)
	assert.True(t, len(name) <= 15) // TAP names must be <= 15 chars

	// Back-to-back names must differ; the old timestamp suffix could not
	// guarantee that.
	seen := map[string]bool{name: true}
	for i := 0; i < 100; i++ {
		next := n.generateTAPName()
		assert.False(t, seen[next], "duplicate TAP name %q", next)
		seen[next] = true
	}
}

func TestOVSNetwork_GetTAPName_Empty(t *testing.T) {
	n := &OVSNetwork{
		config: &Config{
			OVS: &OVSConfig{
				Enable: true,
			},
		},
	}

	// Before setup, should be empty
	assert.Equal(t, "", n.GetTAPName())
}

func TestOVSNetwork_GetOwnership(t *testing.T) {
	n := &OVSNetwork{
		config: &Config{
			OVS: &OVSConfig{
				Enable: true,
			},
		},
	}

	uid, gid := n.getOwnership()
	// Verify getOwnership returns valid values (any uint32 is valid)
	_ = uid
	_ = gid
}

func TestOVSNetwork_Close_NilClient(t *testing.T) {
	n := &OVSNetwork{
		config: &Config{
			OVS: &OVSConfig{
				Enable: true,
			},
		},
		ovsClient: nil,
	}

	err := n.Close()
	assert.NoError(t, err)
}

func TestOVSNetwork_Cleanup_EmptyTAPName(t *testing.T) {
	n := &OVSNetwork{
		config: &Config{
			OVS: &OVSConfig{
				Enable:     true,
				BridgeName: "test-br",
			},
		},
		tapName: "",
	}

	// Cleanup should be no-op when tapName is empty
	err := n.Cleanup(context.TODO())
	assert.NoError(t, err)
}

func TestOVSConfigIntegration(t *testing.T) {
	// Test that OVS config integrates properly with main Config
	config := DefaultConfig()
	require.NotNil(t, config)

	// Enable OVS
	config.OVS = &OVSConfig{
		Enable:     true,
		BridgeName: "br-int",
		SocketPath: "/var/run/openvswitch/db.sock",
		VLAN:       100,
		VLANMode:   "access",
		ExternalIDs: map[string]string{
			"vm-name": "test-vm",
		},
	}

	// Verify OVS is enabled
	assert.True(t, config.OVSEnabled())
	assert.Equal(t, "br-int", config.GetOVSBridgeName())
	assert.Equal(t, "/var/run/openvswitch/db.sock", config.GetOVSSocketPath())

	// Validate
	err := ValidateOVSConfig(config)
	assert.NoError(t, err)
}

func TestVLANBoundaryValues(t *testing.T) {
	tests := []struct {
		name    string
		vlan    uint16
		wantErr bool
	}{
		{"zero", 0, false},
		{"one", 1, false},
		{"max_valid", 4094, false},
		{"just_over_max", 4095, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				OVS: &OVSConfig{
					Enable: true,
					VLAN:   tt.vlan,
				},
			}

			err := ValidateOVSConfig(config)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// ovsNetwork964 builds an OVSNetwork against a socket path that exists but
// is never dialed: NewOVSNetwork only checks the path before building the
// client, so no OVSDB server is needed.
func ovsNetwork964(t *testing.T) *OVSNetwork {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "db.sock")
	require.NoError(t, os.WriteFile(socketPath, nil, 0600))

	n, err := NewOVSNetwork(&Config{OVS: &OVSConfig{Enable: true, SocketPath: socketPath, BridgeName: "br964"}}, nil)
	require.NoError(t, err)
	require.NotNil(t, n)
	return n
}

func TestOVSNetwork964_NewBuildsClientAndCloses(t *testing.T) {
	n := ovsNetwork964(t)
	assert.NotNil(t, n.ovsClient)
	assert.NotNil(t, n.nlManager)
	assert.NotNil(t, n.logger)
	assert.Empty(t, n.GetTAPName())
	assert.NoError(t, n.Close())
}

func TestOVSNetwork964_CleanupReportsFailuresAndForgetsTAP(t *testing.T) {
	// The netlink seam stands in for the kernel, so no host interface is
	// looked up or deleted whatever name the TAP carries.
	ops := &netlinkOps964{}
	netlink.SetNetlinkOps(ops)
	t.Cleanup(netlink.ResetNetlinkOps)

	n := ovsNetwork964(t)
	n.tapName = "tap964"

	// The OVS client is not connected, so the port removal fails too; the
	// TAP deletion runs last and is the error Cleanup reports.
	err := n.Cleanup(context.Background())
	var wrapped *WrappedError
	require.ErrorAs(t, err, &wrapped)
	assert.Equal(t, "failed to delete TAP device", wrapped.Msg)
	var nlErr *netlink.NetlinkError
	require.ErrorAs(t, err, &nlErr)
	assert.Equal(t, netlink.ErrorTypeDeleteFailed, nlErr.Type)
	var delErr *linkDelError964
	require.ErrorAs(t, err, &delErr, "Cleanup must report the seam's deletion error")
	assert.Equal(t, "tap964", delErr.name)
	assert.Equal(t, []string{"tap964"}, ops.deleted, "Cleanup deletes the TAP through the seam")

	assert.Empty(t, n.GetTAPName(), "Cleanup must forget the TAP even when removal fails")
	assert.NoError(t, n.Cleanup(context.Background()), "a second Cleanup has nothing to remove")
	assert.Len(t, ops.deleted, 1, "a second Cleanup must not delete again")
}

// linkDelError964 is the controlled deletion failure netlinkOps964 returns.
type linkDelError964 struct{ name string }

func (e *linkDelError964) Error() string { return "link delete refused: " + e.name }

// unexpectedNetlinkCall964 reports a seam operation the test did not expect.
type unexpectedNetlinkCall964 struct{ op string }

func (e *unexpectedNetlinkCall964) Error() string { return "unexpected netlink call: " + e.op }

// netlinkOps964 is a NetlinkOps fake: every link exists as a TAP, every
// deletion is refused, and no call reaches the host kernel.
type netlinkOps964 struct {
	deleted []string
}

func (o *netlinkOps964) LinkByName(name string) (vnl.Link, error) {
	return &vnl.Tuntap{LinkAttrs: vnl.LinkAttrs{Name: name}, Mode: vnl.TUNTAP_MODE_TAP}, nil
}

func (o *netlinkOps964) LinkDel(link vnl.Link) error {
	name := link.Attrs().Name
	o.deleted = append(o.deleted, name)
	return &linkDelError964{name: name}
}

func (o *netlinkOps964) LinkAdd(vnl.Link) error {
	return &unexpectedNetlinkCall964{op: "LinkAdd"}
}

func (o *netlinkOps964) LinkSetUp(vnl.Link) error {
	return &unexpectedNetlinkCall964{op: "LinkSetUp"}
}

func (o *netlinkOps964) LinkSetDown(vnl.Link) error {
	return &unexpectedNetlinkCall964{op: "LinkSetDown"}
}

func (o *netlinkOps964) LinkSetMTU(vnl.Link, int) error {
	return &unexpectedNetlinkCall964{op: "LinkSetMTU"}
}

func (o *netlinkOps964) LinkList() ([]vnl.Link, error) {
	return nil, &unexpectedNetlinkCall964{op: "LinkList"}
}

func TestOVSNetwork964_OwnershipIsCurrentUser(t *testing.T) {
	n := ovsNetwork964(t)
	uid, gid := n.getOwnership()
	assert.Equal(t, uint32(os.Getuid()), uid)
	assert.Equal(t, uint32(os.Getgid()), gid)
}
