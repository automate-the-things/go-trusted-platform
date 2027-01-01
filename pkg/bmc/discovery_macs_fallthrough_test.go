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

package bmc

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// TestDiscoverMACs_IPMIFallthroughFailedRead covers a controller configured
// for IPMI whose Redfish service has the interface collection and fails to
// serve it: that is a failed read, and the lack of the collection is not.
func TestDiscoverMACs_IPMIFallthroughFailedRead(t *testing.T) {
	const collection = "/redfish/v1/Systems/1/EthernetInterfaces"
	for name, code := range map[string]int{
		"failed read":   http.StatusInternalServerError,
		"no collection": http.StatusNotFound,
	} {
		t.Run(name, func(t *testing.T) {
			stubIPMIOEMHostMACUnsupported(t)
			host, port, ts := startTLSMux(t, interceptMux(
				multiNICRedfishMux([]string{"AA:BB:CC:00:00:01"}),
				map[string]http.HandlerFunc{collection: failWith(code)}))
			defer ts.Close()
			saved := redfishProbePort
			redfishProbePort = port
			t.Cleanup(func() { redfishProbePort = saved })

			_, err := DiscoverMACs(context.Background(), &Config{
				Address:  host,
				Port:     623,
				Protocol: ProtocolIPMI,
				Username: "admin",
				Password: "pass",
				TLS:      tlsProviderFromTLSServer(ts),
			}, newTestLogger())
			if code == http.StatusInternalServerError {
				requireMACRead(t, err, collection)
				return
			}
			var unsupported ErrMACDiscoveryUnsupported
			if !errors.As(err, &unsupported) || unsupported.Protocol != ProtocolIPMI {
				t.Fatalf("error = %v, want ErrMACDiscoveryUnsupported for IPMI", err)
			}
		})
	}
}
