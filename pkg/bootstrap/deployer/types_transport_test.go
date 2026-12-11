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

package deployer

import (
	"os"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/internal/fipsmode"
)

// TestMain runs this package's tests, whose fixtures deploy over SSH, with
// the non-FIPS transport default under `make test-fips` too.
// TestDeployConfigApplyDefaultsTransportForMode tests both modes.
func TestMain(m *testing.M) {
	fipsmode.SetForTesting(func() bool { return false })
	os.Exit(m.Run())
}

// TestDeployConfigApplyDefaultsTransportForMode: in a FIPS process an empty
// transport means the QUIC deploy agent; outside FIPS it still means SSH.
// An explicit transport is kept in either mode.
func TestDeployConfigApplyDefaultsTransportForMode(t *testing.T) {
	tests := []struct {
		name      string
		fips      bool
		transport string
		want      string
	}{
		{"non-FIPS empty is ssh", false, "", TransportSSH},
		{"non-FIPS ssh kept", false, TransportSSH, TransportSSH},
		{"non-FIPS quic kept", false, TransportQUIC, TransportQUIC},
		{"FIPS empty is quic", true, "", TransportQUIC},
		{"FIPS quic kept", true, TransportQUIC, TransportQUIC},
		{"FIPS explicit ssh kept for Validate", true, TransportSSH, TransportSSH},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DefaultTransportForMode(tt.fips); tt.transport == "" && got != tt.want {
				t.Errorf("DefaultTransportForMode(%v) = %q, want %q", tt.fips, got, tt.want)
			}
			c := &DeployConfig{Transport: tt.transport}
			c.applyDefaultsForMode(tt.fips)
			if c.Transport != tt.want {
				t.Errorf("Transport = %q, want %q", c.Transport, tt.want)
			}
			if c.Port != DefaultSSHPort || c.AgentPort != DefaultAgentPort {
				t.Errorf("Port, AgentPort = %d, %d; want the defaults %d, %d", c.Port, c.AgentPort, DefaultSSHPort, DefaultAgentPort)
			}
		})
	}
}
