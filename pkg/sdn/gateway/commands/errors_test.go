package commands

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
)

// TestTypedErrors_MessageAndCause checks that every typed error names the
// operator-facing detail it carries and keeps its cause reachable through
// errors.Is, so a caller can match on the underlying failure.
func TestTypedErrors_MessageAndCause(t *testing.T) {
	cause := errors.New("root cause")
	tests := []struct {
		name     string
		err      error
		contains []string
		cause    error
	}{
		{"config section", &ErrConfigSection{Section: "sdn", Cause: cause}, []string{"section sdn", "root cause"}, cause},
		{"sdn required", &ErrSDNRequiredForService{Service: "firewall"}, []string{"service firewall", "ovs: subsection"}, nil},
		{"no zone networks", &ErrNoZoneNetworks{Service: "zones"}, []string{"service zones", "sdn.environment"}, nil},
		{"ovs client init", &ErrOVSClientInit{Socket: "/run/ovs.sock", Cause: cause}, []string{"/run/ovs.sock", "root cause"}, cause},
		{"ovs connect", &ErrOVSConnectFailed{Socket: "/run/ovs.sock", Cause: cause}, []string{"connecting to OVSDB at /run/ovs.sock", "root cause"}, cause},
		{"bridge", &ErrBridgeNotProvisioned{Bridge: "br-int", Cause: cause}, []string{"bridge br-int", "root cause"}, cause},
		{"ca file with cause", &ErrCAFileLoadFailed{Path: "/etc/ca.pem", Cause: cause}, []string{"/etc/ca.pem", "root cause"}, cause},
		{"ca file empty", &ErrCAFileLoadFailed{Path: "/etc/ca.pem"}, []string{"/etc/ca.pem", "no certificates found"}, nil},
		{"id cert mismatch", &ErrGatewayIDCertMismatch{GatewayID: "gw-1", CertCN: "gw-2", CertFile: "/etc/c.pem"}, []string{`"gw-1"`, `"gw-2"`, "/etc/c.pem"}, nil},
		{"id not reportable", &ErrGatewayIDNotReportable{GatewayID: " gw-1"}, []string{`" gw-1"`, "whitespace"}, nil},
		{"tofu dir unset", &ErrTOFUPinDirUnset{}, []string{"--data-dir is empty"}, nil},
		{"tofu dir unusable", &ErrTOFUPinDirUnusable{Dir: "/var/tofu", Cause: cause}, []string{"/var/tofu", "root cause"}, cause},
		{"overlay record missing", &ErrOverlayPlatformRecordMissing{Record: "device 42", Cause: cause}, []string{"no device 42", "root cause"}, cause},
		{"ipam with cause", &ErrOverlayIPAMAllocation{IP: "10.0.0.x", Reason: "unparsable", Cause: cause}, []string{`"10.0.0.x"`, "unparsable", "root cause"}, cause},
		{"ipam without cause", &ErrOverlayIPAMAllocation{IP: "192.0.2.1", Reason: "outside the fabric"}, []string{`"192.0.2.1"`, "outside the fabric"}, nil},
		{"config unreadable", &ErrServiceConfigUnreadable{Process: "proxy", Cause: cause}, []string{"service proxy", "root cause"}, cause},
		{"stale sweep", &ErrStaleTunnelSweep{Cause: cause}, []string{"stale tunnel state", "root cause"}, cause},
		{"tunnels record", &ErrTunnelsRecord{Path: "/var/rec", Cause: cause}, []string{"record /var/rec", "root cause"}, cause},
		{"hosts nothing", &ErrProcessHostsNothing{Process: "vpn"}, []string{"service vpn", "none of its services"}, nil},
		{"ipc failed", &ErrServiceIPCFailed{Process: "vpn", Cause: cause}, []string{"service vpn", "root cause"}, cause},
		{"metrics listen", &ErrMetricsListen{Address: "127.0.0.1:1", Cause: cause}, []string{"listen on 127.0.0.1:1", "root cause"}, cause},
		{"metrics serve", &ErrMetricsServe{Address: "127.0.0.1:1", Cause: cause}, []string{"serving 127.0.0.1:1", "root cause"}, cause},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := tc.err.Error()
			for _, want := range tc.contains {
				assert.Contains(t, msg, want)
			}
			if tc.cause != nil {
				assert.ErrorIs(t, tc.err, tc.cause)
			}
		})
	}
}

// TestErrOverlayPlatformRecordMissing_MatchesTheSentinel checks that a
// missing platformd record matches the gateway's not-found sentinel as well
// as its own cause.
func TestErrOverlayPlatformRecordMissing_MatchesTheSentinel(t *testing.T) {
	cause := errors.New("not found")
	err := &ErrOverlayPlatformRecordMissing{Record: "device 7", Cause: cause}
	assert.ErrorIs(t, err, gateway.ErrOverlayRecordNotFound)
	assert.ErrorIs(t, err, cause)
}
