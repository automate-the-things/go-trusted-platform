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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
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
				// The built-in port is the trunk: a one-member OVS bond.
				require.Len(t, a.NetworkConfig.Bonds, 1)
				assert.Equal(t, []string{"eth0"}, a.NetworkConfig.Bonds[0].Interfaces)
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

// raspberryPi3BPlusMemoryMB is the whole RAM of a Raspberry Pi 3 Model B+
// (docs/firmware/rpi.md), before the kernel, platformd and QEMU take any.
const raspberryPi3BPlusMemoryMB = 1024

// TestRaspberryPi3BPlus_NoComputeTemplate holds the 1 GB decision of row
// #2614 (plan slice 6): a compute node must hold one VM of the compute
// default size, and a 3B+ compute template would be rpi4/compute.yaml with
// the 3B+'s names, which leaves that size at the compute default. The
// default is more than the 3B+'s whole RAM, so no 3B+ compute template
// ships and `--model rpi3b+ --role compute` is refused. The test fails when
// the decision is out of date: when the default VM fits in 1 GB, when
// rpi4/compute.yaml sets its own VM size, or when a 3B+ compute template is
// added while the default does not fit.
func TestRaspberryPi3BPlus_NoComputeTemplate(t *testing.T) {
	vm := compute.DefaultOrchestratorConfig(compute.ComputeTypeVM)
	require.Greater(t, vm.DefaultMemory, raspberryPi3BPlusMemoryMB,
		"the default compute VM (%d MB) fits in a 3B+'s 1 GB: row #2614 slice 6 is to be decided again", vm.DefaultMemory)

	raw, err := os.ReadFile(raspberryPiTemplate{"rpi4", "compute"}.path())
	require.NoError(t, err)
	var tmpl struct {
		Compute map[string]any `yaml:"compute"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &tmpl), "rpi4/compute.yaml")
	assert.NotContains(t, tmpl.Compute, "default_memory",
		"rpi4/compute.yaml sets a VM size under a key platformd does not read")
	assert.Zero(t, templateVMMemory(t, raspberryPiTemplate{"rpi4", "compute"}.path()),
		"rpi4/compute.yaml sets its own VM size: the 3B+ decision of row #2614 slice 6 is to be decided again")

	_, err = os.Stat(raspberryPiTemplate{"rpi3b+", "compute"}.path())
	assert.ErrorIs(t, err, os.ErrNotExist, "a 3B+ compute template ships though the default compute VM does not fit in its 1 GB")
}

// templateVMMemory is the VM size in MB the template at path sets, read the
// way platformd loads it; 0 when the template leaves it at the default.
func templateVMMemory(t *testing.T, path string) int {
	t.Helper()
	a := loadTemplate(t, path)
	if a.ComputeConfig == nil {
		return 0
	}
	return a.ComputeConfig.DefaultMemory
}

// TestTemplateVMMemory_SeesASizeTheTemplateSets sets a VM size in a copy of
// rpi4/compute.yaml, under the key docs/compute/engineering.md names, and
// wants templateVMMemory to return it: a reading that misses a set size
// would keep TestRaspberryPi3BPlus_NoComputeTemplate green for ever.
func TestTemplateVMMemory_SeesASizeTheTemplateSets(t *testing.T) {
	raw, err := os.ReadFile(raspberryPiTemplate{"rpi4", "compute"}.path())
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	section, _ := doc["compute"].(map[string]any)
	if section == nil {
		section = map[string]any{}
	}
	section["defaultmemory"] = 768
	doc["compute"] = section
	raw, err = yaml.Marshal(doc)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "compute.yaml")
	require.NoError(t, os.WriteFile(path, raw, 0o600))

	assert.Equal(t, 768, templateVMMemory(t, path))
}

// The Pi 4 gateway's trunk is its one built-in port, a one-member OVS bond on
// br-fabric; its zone addresses resolve to zone ports on that bridge, each
// tagged with the zone's VLAN from the plan: the x10 gateway's zones (port
// class gateway, transit included), one port per zone.
func TestRaspberryPiGatewayTemplate_ZonePortsOnTheTrunk(t *testing.T) {
	a := loadTemplate(t, raspberryPiTemplate{"rpi4", "gateway"}.path())
	require.NoError(t, a.SDNConfig.Validate())
	assert.Empty(t, a.NetworkConfig.VLANs, "a Linux 802.1Q zone interface forwards around the zone matrix")

	require.Len(t, a.NetworkConfig.Bonds, 1)
	trunk := a.NetworkConfig.Bonds[0]
	assert.Equal(t, installer.BondTypeOVS, trunk.Type)
	assert.Equal(t, "br-fabric", trunk.Bridge)
	assert.Equal(t, []string{"eth0"}, trunk.Interfaces)
	assert.Equal(t, "br-fabric", a.SDNConfig.OVS.Bridge, "the gateway datapath rides the trunk bridge")

	addrs, err := a.zoneAddresses()
	require.NoError(t, err)
	want := map[uint16]string{
		1800: "198.18.0.2/24", // transit
		1801: "198.18.1.2/24", // fabric
		1804: "198.18.4.2/24", // quarantine
		1805: "192.0.2.2/24",  // provisioning
		1806: "198.18.6.2/24", // control-plane
		1808: "198.18.8.2/24", // backup
	}
	got := map[uint16]string{}
	for _, za := range addrs {
		assert.Equal(t, "br-fabric", za.bridge, "zone port %s", za.port)
		assert.Equal(t, zonePortName(za.vlan), za.port)
		got[za.vlan] = za.addr
	}
	assert.Equal(t, want, got)
}

// TestRaspberryPiGatewayTemplate_WANFacingDefaults pins what the Pi gateway,
// a node with a public WAN port, does not carry: a BMC section or a BMC trust
// policy (the board has no BMC, and tofu would pin whatever answered), a
// public DNS fallback that would carry internal names off the node, a
// wildcard SAN on a certificate issued over http-01 (ACME refuses it), and a
// key config with debug on.
func TestRaspberryPiGatewayTemplate_WANFacingDefaults(t *testing.T) {
	a := loadTemplate(t, raspberryPiTemplate{"rpi4", "gateway"}.path())
	assert.Nil(t, a.BMCConfig, "a Raspberry Pi 4 has no BMC")

	raw, err := os.ReadFile(raspberryPiTemplate{"rpi4", "gateway"}.path())
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &doc))

	assert.NotContains(t, doc, "bmc", "no bmc: section")
	if trustSection, ok := doc["trust"].(map[string]any); ok {
		assert.NotContains(t, trustSection, "bmc", "no BMC verification policy (tofu would pin the first answer)")
	}

	dns, ok := doc["dns"].(map[string]any)
	require.True(t, ok, "the gateway names the control plane's resolver")
	resolver, ok := dns["resolver"].(map[string]any)
	require.True(t, ok)
	assert.NotEmpty(t, resolver["servers"])
	assert.Empty(t, resolver["fallback"], "internal names never go to a public resolver")

	webservices, ok := doc["webservices"].([]any)
	require.True(t, ok)
	http01 := 0
	for _, w := range webservices {
		ws := w.(map[string]any)
		cert, _ := ws["certificate"].(map[string]any)
		acme, _ := cert["acme"].(map[string]any)
		if !usesHTTP01(acme) {
			continue
		}
		http01++
		sans, _ := cert["sans"].(map[string]any)
		dnsNames, _ := sans["dns"].([]any)
		for _, n := range dnsNames {
			assert.False(t, strings.HasPrefix(n.(string), "*."),
				"%s: ACME issues no wildcard over http-01: %s", ws["name"], n)
		}
	}
	assert.Equal(t, 1, http01, "the public webservice is the http-01 certificate")

	var debugOn []string
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch n := v.(type) {
		case map[string]any:
			for k, child := range n {
				if k == "debug" && child == true {
					debugOn = append(debugOn, path)
				}
				walk(path+"."+k, child)
			}
		case []any:
			for _, child := range n {
				walk(path+"[]", child)
			}
		}
	}
	walk("", doc)
	assert.Empty(t, debugOn, "debug is off on every key config")
}

// usesHTTP01 reports whether a certificate's acme: section, or its
// cross-sign, answers http-01.
func usesHTTP01(acme map[string]any) bool {
	if acme["challenge"] == "http-01" {
		return true
	}
	cross, _ := acme["cross-sign"].(map[string]any)
	return cross["challenge"] == "http-01"
}
