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

package bootstrap

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/deployer"
)

// TestValidateTransportForMode: a FIPS process deploys over QUIC and refuses
// SSH (an empty transport means quic there, so it asks for the agent_* keys);
// outside FIPS an empty transport still means ssh. Each case runs with and
// without the agent credentials.
func TestValidateTransportForMode(t *testing.T) {
	type want struct {
		effective string
		invalid   string // field of ErrInvalidConfig, "" = none
		missing   string // field of ErrMissingRequiredField, "" = none
	}
	tests := []struct {
		name      string
		fips      bool
		transport string
		withAgent bool
		want      want
	}{
		{"non-FIPS empty", false, "", false, want{effective: deployer.TransportSSH}},
		{"non-FIPS ssh", false, deployer.TransportSSH, false, want{effective: deployer.TransportSSH}},
		{"non-FIPS quic without agent keys", false, deployer.TransportQUIC, false, want{effective: deployer.TransportQUIC, missing: "deployer.agent_cert"}},
		{"non-FIPS quic", false, deployer.TransportQUIC, true, want{effective: deployer.TransportQUIC}},
		{"non-FIPS unknown", false, "telnet", true, want{effective: "telnet", invalid: "deployer.transport"}},
		{"FIPS empty without agent keys", true, "", false, want{effective: deployer.TransportQUIC, missing: "deployer.agent_cert"}},
		{"FIPS empty", true, "", true, want{effective: deployer.TransportQUIC}},
		{"FIPS ssh", true, deployer.TransportSSH, true, want{effective: deployer.TransportSSH, invalid: "deployer.transport"}},
		{"FIPS quic", true, deployer.TransportQUIC, true, want{effective: deployer.TransportQUIC}},
		{"FIPS unknown", true, "telnet", true, want{effective: "telnet", invalid: "deployer.transport"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &DeployerConfig{Host: "192.0.2.10", Transport: tt.transport}
			if tt.withAgent {
				d.AgentCert = "/etc/deployer/client.crt"
				d.AgentKey = "/etc/deployer/client.key"
				d.AgentCA = "/etc/deployer/agent-ca.crt"
			}
			if got := d.effectiveTransportForMode(tt.fips); got != tt.want.effective {
				t.Errorf("effectiveTransportForMode(%v) = %q, want %q", tt.fips, got, tt.want.effective)
			}
			err := d.validateTransportForMode(tt.fips)
			switch {
			case tt.want.invalid != "":
				var target ErrInvalidConfig
				if !errors.As(err, &target) || target.Field != tt.want.invalid {
					t.Fatalf("validateTransportForMode = %v, want ErrInvalidConfig on %s", err, tt.want.invalid)
				}
			case tt.want.missing != "":
				var target ErrMissingRequiredField
				if !errors.As(err, &target) || target.Field != tt.want.missing {
					t.Fatalf("validateTransportForMode = %v, want ErrMissingRequiredField on %s", err, tt.want.missing)
				}
			default:
				if err != nil {
					t.Fatalf("validateTransportForMode = %v, want nil", err)
				}
			}
		})
	}
}
