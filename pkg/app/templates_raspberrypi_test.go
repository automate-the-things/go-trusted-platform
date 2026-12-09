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

package app

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// raspberryPiTemplate names a template `diskimage create --model <model>
// --role <role>` builds.
type raspberryPiTemplate struct{ model, role string }

func (p raspberryPiTemplate) path() string {
	return filepath.Join(templateRoot, "dedicated", "raspberrypi", p.model, p.role+".yaml")
}

// The Raspberry Pi templates, each with its board. The hardware model is the
// board name pkg/diskimage/rpi gives the image, so the quirk the installer
// resolves and the template agree.
var raspberryPiTemplates = map[raspberryPiTemplate]string{
	{"rpi4", "compute"}:       "Raspberry Pi 4 Model B",
	{"rpi5", "compute"}:       "Raspberry Pi 5",
	{"cm4", "control-plane"}:  "Raspberry Pi Compute Module 4",
	{"rpi4", "control-plane"}: "Raspberry Pi 4 Model B",
	{"rpi5", "control-plane"}: "Raspberry Pi 5",
	{"rpi4", "gateway"}:       "Raspberry Pi 4 Model B",
}

func TestRaspberryPiTemplates_LoadAndValidate(t *testing.T) {
	for template, board := range raspberryPiTemplates {
		t.Run(template.model+"/"+template.role, func(t *testing.T) {
			a := loadTemplate(t, template.path())

			require.NotNil(t, a.SDNConfig)
			require.NoError(t, a.SDNConfig.Validate())
			require.NotNil(t, a.NetworkConfig)
			require.NoError(t, a.NetworkConfig.Validate(a.SDNConfig.Plan()))
			require.NoError(t, a.validateHostNetwork())

			assert.Equal(t, installer.HostRole(template.role), a.NetworkConfig.Role)
			if template.role == string(installer.HostRoleGateway) {
				// The gateway's switch trunk is a one-member ovs bond
				// on br-fabric (TestRaspberryPiGatewayTemplate_ZonePortsOnTheTrunk).
				require.Len(t, a.NetworkConfig.Bonds, 1)
				assert.Len(t, a.NetworkConfig.Bonds[0].Interfaces, 1)
			} else {
				assert.Empty(t, a.NetworkConfig.Bonds, "a one-port Pi has no bond")
			}
			require.NotNil(t, a.OSConfig)
			assert.Equal(t, "aarch64", a.OSConfig.Architecture)
			assert.Equal(t, "Raspberry Pi", a.HardwareManufacturer)
			assert.Equal(t, board, a.HardwareModel)
			require.NotNil(t, a.TPMConfig.IDevID)
			assert.Equal(t, board, a.TPMConfig.IDevID.Model)
			assert.Equal(t, []uint{0, 4, 7, 9}, a.SealPCRs, "U-Boot's TCG2 PCRs and the EFI stub's")
		})
	}
}

// A Pi control plane is a standalone one: QuicBaaS on the file backend with
// no Raft peers to join.
func TestRaspberryPiControlPlaneTemplates_Standalone(t *testing.T) {
	for template := range raspberryPiTemplates {
		if template.role != string(installer.HostRoleControlPlane) {
			continue
		}
		t.Run(template.model, func(t *testing.T) {
			a := loadTemplate(t, template.path())
			require.NotNil(t, a.QuicBaaSConfig)
			assert.Equal(t, "file", a.QuicBaaSConfig.StorageBackend)
			assert.Empty(t, a.QuicBaaSConfig.JoinAddresses)
		})
	}
}

// The Pi 5 has one Ethernet port, so the template carries no bond; a bond
// with one member is a configuration the validation refuses.
func TestRaspberryPiComputeTemplates_OneMemberBondRefused(t *testing.T) {
	a := loadTemplate(t, raspberryPiTemplate{"rpi5", "compute"}.path())
	a.NetworkConfig.Bonds = []installer.BondConfig{{Name: "bond0", Mode: "active-backup", Interfaces: []string{"eth0"}}}

	err := a.validateHostNetwork()

	var hostErr ErrHostNetworkValidation
	require.True(t, errors.As(err, &hostErr), "got %v", err)
	var cfgErr *installer.InstallerError
	require.True(t, errors.As(err, &cfgErr), "got %v", err)
	assert.Equal(t, installer.ErrorTypeInvalidConfig, cfgErr.Type)
	assert.Contains(t, cfgErr.Message, "at least two member interfaces")
}

// The Pi 4 gateway routes its zones through the OVS pipelines on br-fabric:
// its built-in port is a one-member ovs bond (a plain trunk port), every zone
// address is an OVS internal port tagged with the zone's VLAN, and the
// template gives the gateway no Linux 802.1Q zone interface, which would
// forward around the zone matrix and NAT64.
func TestRaspberryPiGatewayTemplate_ZonePortsOnTheTrunk(t *testing.T) {
	a := loadTemplate(t, raspberryPiTemplate{"rpi4", "gateway"}.path())
	require.NotNil(t, a.NetworkConfig)
	assert.Empty(t, a.NetworkConfig.VLANs, "no Linux 802.1Q zone interface on a gateway")

	require.Len(t, a.NetworkConfig.Bonds, 1)
	trunk := a.NetworkConfig.Bonds[0]
	assert.Equal(t, installer.BondType("ovs"), trunk.Type)
	assert.Equal(t, "br-fabric", trunk.Bridge)
	assert.Equal(t, []string{"eth0"}, trunk.Interfaces)

	require.NotNil(t, a.SDNConfig)
	require.NoError(t, a.SDNConfig.Validate(), "the plan the zone ports are numbered from")
	got, err := a.zoneAddresses()
	require.NoError(t, err)
	want := []zoneAddress{
		{bridge: "br-fabric", port: "zone400", vlan: 400, addr: "10.4.0.2/24"},
		{bridge: "br-fabric", port: "zone401", vlan: 401, addr: "10.4.1.2/24"},
		{bridge: "br-fabric", port: "zone404", vlan: 404, addr: "10.4.4.2/24"},
		{bridge: "br-fabric", port: "zone405", vlan: 405, addr: "192.0.2.2/24"},
		{bridge: "br-fabric", port: "zone406", vlan: 406, addr: "10.4.6.2/24"},
		{bridge: "br-fabric", port: "zone408", vlan: 408, addr: "10.4.8.2/24"},
	}
	assert.ElementsMatch(t, want, got)
	for _, z := range got {
		assert.NotEqual(t, "eth0", z.port, "zone address on the trunk member")
	}
}
