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

package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/rmcpsim"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// dispatchTestPassword is long enough for the RAKP handshake in FIPS mode.
const dispatchTestPassword = "simulator_password"

// serverTrust is a bmc.TLSProvider that trusts only the certificate of one
// httptest TLS server; verification stays on.
type serverTrust struct {
	roots *x509.CertPool
}

// TLSConfig returns a verifying TLS 1.3 config rooted at the test server.
func (p serverTrust) TLSConfig(_ context.Context, _ string) (*tls.Config, error) {
	return &tls.Config{RootCAs: p.roots, MinVersion: tls.VersionTLS13}, nil
}

// fakeRedfishBMC starts a loopback Redfish service whose one system reports
// PowerState "Off". It returns the server and a counter of requests it saw.
func fakeRedfishBMC(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	reply := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/redfish/v1/", reply(map[string]any{
		"Systems":  map[string]string{"@odata.id": "/redfish/v1/Systems"},
		"Chassis":  map[string]string{"@odata.id": "/redfish/v1/Chassis"},
		"Managers": map[string]string{"@odata.id": "/redfish/v1/Managers"},
	}))
	mux.HandleFunc("/redfish/v1/Systems", reply(map[string]any{
		"Members": []map[string]string{{"@odata.id": "/redfish/v1/Systems/1"}},
	}))
	mux.HandleFunc("/redfish/v1/Chassis", reply(map[string]any{
		"Members": []map[string]string{{"@odata.id": "/redfish/v1/Chassis/1"}},
	}))
	mux.HandleFunc("/redfish/v1/Managers", reply(map[string]any{
		"Members": []map[string]string{{"@odata.id": "/redfish/v1/Managers/1"}},
	}))
	mux.HandleFunc("/redfish/v1/Managers/1", reply(map[string]any{
		"VirtualMedia": map[string]string{"@odata.id": "/redfish/v1/Managers/1/VirtualMedia"},
	}))
	mux.HandleFunc("/redfish/v1/Systems/1", reply(map[string]any{
		"PowerState": "Off",
		"Actions": map[string]any{
			"#ComputerSystem.Reset": map[string]string{
				"target": "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset",
			},
		},
	}))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mux.ServeHTTP(w, r)
	}))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &hits
}

// TestDaemonBMCService_ProtocolDispatch proves the service the daemon builds
// picks the client from the profile's protocol: Redfish over HTTPS, IPMI over
// RMCP+, and an unknown protocol is refused.
func TestDaemonBMCService_ProtocolDispatch(t *testing.T) {
	srv, hits := fakeRedfishBMC(t)
	tcp, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("test server address is %T, want *net.TCPAddr", srv.Listener.Addr())
	}
	host, port := tcp.IP.String(), tcp.Port

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	sim, err := rmcpsim.New(rmcpsim.Options{
		Addr:     "127.0.0.1:0",
		Username: "admin",
		Password: dispatchTestPassword,
		Logger:   slog.Default(),
	})
	if err != nil {
		t.Fatalf("rmcpsim.New: %v", err)
	}
	if err := sim.Start(); err != nil {
		t.Fatalf("sim.Start: %v", err)
	}
	t.Cleanup(sim.Stop)

	const (
		redfishID     uint64 = 1
		ipmiID        uint64 = 2
		unsupportedID uint64 = 3
	)
	profiles := newMockProfileService()
	profiles.profiles[redfishID] = &entities.DeviceProfile{ID: redfishID, BMC: &entities.BMCConfig{
		Address:  host,
		Port:     port,
		Username: "admin",
		Password: dispatchTestPassword,
		Protocol: entities.BMCProtocolRedfish,
	}}
	profiles.profiles[ipmiID] = &entities.DeviceProfile{ID: ipmiID, BMC: &entities.BMCConfig{
		Address:  sim.LocalAddr().IP.String(),
		Port:     sim.LocalAddr().Port,
		Username: "admin",
		Password: dispatchTestPassword,
		Protocol: entities.BMCProtocolIPMI,
	}}
	profiles.profiles[unsupportedID] = &entities.DeviceProfile{ID: unsupportedID, BMC: &entities.BMCConfig{
		Address:  host,
		Port:     port,
		Username: "admin",
		Password: dispatchTestPassword,
		Protocol: entities.BMCProtocol("snmp"),
	}}

	svc, err := newDaemonBMCService(newDeviceProfileStore(profiles, serverTrust{roots: roots}, nil), nil, slog.Default())
	if err != nil {
		t.Fatalf("newDaemonBMCService: %v", err)
	}

	t.Run("redfish profile is contacted over HTTPS", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		state, err := svc.PowerStatus(ctx, redfishID)
		if err != nil {
			t.Fatalf("PowerStatus: %v", err)
		}
		if state != bmc.PowerStateOff {
			t.Fatalf("PowerStatus = %q, want %q (the Redfish server's state)", state, bmc.PowerStateOff)
		}
		if hits.Load() == 0 {
			t.Fatal("the Redfish server saw no request")
		}
	})

	t.Run("ipmi profile is contacted over IPMI", func(t *testing.T) {
		before := hits.Load()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		state, err := svc.PowerStatus(ctx, ipmiID)
		if err != nil {
			t.Fatalf("PowerStatus: %v", err)
		}
		if state != bmc.PowerStateOn {
			t.Fatalf("PowerStatus = %q, want %q (the simulator's state)", state, bmc.PowerStateOn)
		}
		if got := hits.Load(); got != before {
			t.Fatalf("the Redfish server saw %d requests during an IPMI read", got-before)
		}
	})

	t.Run("unsupported protocol is refused", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := svc.PowerStatus(ctx, unsupportedID)
		var invalid bmc.ErrInvalidConfig
		if !errors.As(err, &invalid) {
			t.Fatalf("PowerStatus error = %v, want bmc.ErrInvalidConfig", err)
		}
	})
}
