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

package switchmgmt

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"testing"
)

// Output as NX-OS prints it: headers, rules, and port lists that go on in
// indented lines. VLAN 10, 9 and 1/2 stand in it only as parts of other values.
const (
	nexusVLANBrief = `
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Eth1/3, Eth1/4, Eth1/5, Eth1/6
                                                Eth1/7, Eth1/8
100  VLAN0010                         active    Eth1/10, Eth1/11, Eth1/12
                                                20 more
200  rack 9                           act/lshut Po10
`
	nexusInterfaceStatus = `
--------------------------------------------------------------------------------
Port          Name               Status    Vlan      Duplex  Speed   Type
--------------------------------------------------------------------------------
mgmt0         --                 connected routed    full    1000    --
Eth1/10       to Eth1/2          connected trunk     full    10G     10Gbase-SR
Eth1/11       --                 notconnec 1         auto    auto    --
              Eth1/3
Po10          uplink             connected trunk     full    20G     --
`
)

func verifyNexus(t *testing.T, vlanOutput, portOutput string, vlans []VLANConfig, ports []PortConfig) error {
	t.Helper()
	mock := newMockSSHExecutor()
	// A terminal session ends its lines with CR LF.
	mock.outputs["show vlan brief"] = strings.ReplaceAll(vlanOutput, "\n", "\r\n")
	mock.outputs["show interface status"] = strings.ReplaceAll(portOutput, "\n", "\r\n")
	config := &Config{Vendor: VendorCiscoNexus, Host: "192.0.2.1", User: "admin", VLANs: vlans, Ports: ports}
	return newCiscoNexusWithExecutor(config, slog.New(slog.DiscardHandler), mock).Verify(context.Background(), config)
}

func wantVerified(t *testing.T, err error, want bool) {
	t.Helper()
	if want {
		if err != nil {
			t.Errorf("Verify() = %v, want no error", err)
		}
		return
	}
	var failed ErrVerificationFailed
	if !errors.As(err, &failed) {
		t.Errorf("Verify() = %v, want ErrVerificationFailed", err)
	}
}

func TestCiscoNexus_Verify_VLANIsTheWholeFirstColumn(t *testing.T) {
	for id, want := range map[int]bool{1: true, 100: true, 200: true, 10: false, 9: false, 20: false, 2: false} {
		t.Run(strconv.Itoa(id), func(t *testing.T) {
			wantVerified(t, verifyNexus(t, nexusVLANBrief, "", []VLANConfig{{ID: id}}, nil), want)
		})
	}
}

func TestCiscoNexus_Verify_PortIsTheWholeFirstColumn(t *testing.T) {
	for port, want := range map[string]bool{
		"Eth1/10":        true,
		"Ethernet1/10":   true,
		"Eth1/10-11":     true,
		"mgmt0":          true,
		"Po10":           true,
		"port-channel10": true,
		"Eth1/1":         false,
		"Ethernet1/1":    false,
		"Eth1/2":         false,
		"Eth1/3":         false,
		"Eth1/9-10":      false,
		"Po1":            false,
	} {
		t.Run(port, func(t *testing.T) {
			ports := []PortConfig{{Port: port, Mode: "access", AccessVLAN: 1}}
			wantVerified(t, verifyNexus(t, "", nexusInterfaceStatus, nil, ports), want)
		})
	}
}

// A switch that prints the long form is compared the same way.
func TestCiscoNexus_Verify_LongPortNamesInTheOutput(t *testing.T) {
	output := "Ethernet1/10  --  connected trunk\nport-channel10  --  connected trunk"
	for port, want := range map[string]bool{
		"Ethernet1/10": true, "Eth1/10": true, "port-channel10": true, "Po10": true,
		"Ethernet1/1": false, "Eth1/1": false, "port-channel1": false,
	} {
		t.Run(port, func(t *testing.T) {
			ports := []PortConfig{{Port: port, Mode: "access", AccessVLAN: 1}}
			wantVerified(t, verifyNexus(t, "", output, nil, ports), want)
		})
	}
}
