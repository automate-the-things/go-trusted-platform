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
	"log/slog"
	"net/http"
	"sync/atomic"
	"testing"
)

const (
	altPortUser     = "admin-of-8623"
	altPortPassword = "password-of-8623"
	redfishUser     = "admin-of-443"
	redfishPassword = "password-of-443"
)

// accountCounter counts the requests a Redfish endpoint gets, by account.
type accountCounter struct {
	requests, own, foreign atomic.Int64
}

// startCountingRedfish starts a Redfish endpoint that stands for the
// controller on port 443, whose account is redfishUser, and points the
// fallback port at it.
func startCountingRedfish(t *testing.T) (host string, tls TLSProvider, count *accountCounter) {
	t.Helper()
	count = &accountCounter{}
	redfish := multiNICRedfishMux([]string{"00:25:90:00:02:AA"})
	host, port, server := startTLSHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.requests.Add(1)
		if user, password, ok := r.BasicAuth(); ok {
			if user == redfishUser && password == redfishPassword {
				count.own.Add(1)
			} else {
				count.foreign.Add(1)
			}
		}
		redfish.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	saved := redfishProbePort
	redfishProbePort = port
	t.Cleanup(func() { redfishProbePort = saved })
	return host, tlsProviderFromTLSServer(server), count
}

func assertPortRefused(t *testing.T, err error) {
	t.Helper()
	var invalid ErrInvalidConfig
	if !errors.As(err, &invalid) || invalid.Field != "port" {
		t.Fatalf("err = %v, want ErrInvalidConfig for port", err)
	}
}

// Two controllers share an address: IPMI on 8623 and Redfish on 443, each
// with its own account. No operation of the first sends its account, or
// anything else, to the second.
func TestIPMIClient_NonstandardPortNeverUsesTheRedfishPort(t *testing.T) {
	ctx := context.Background()
	host, tls, count := startCountingRedfish(t)
	client := newIPMIClient(&Config{
		Address:  host,
		Port:     8623,
		Protocol: ProtocolIPMI,
		Username: altPortUser,
		Password: altPortPassword,
		TLS:      tls,
	}, slog.Default())
	t.Cleanup(func() { client.Close() })

	assertPortRefused(t, client.ensureRedfishClient())
	assertPortRefused(t, client.MountISO(ctx, "https://198.51.100.5/boot.iso"))
	assertPortRefused(t, client.UnmountISO(ctx))
	assertPortRefused(t, client.MountVirtualMedia(ctx, &MediaSpec{URL: "https://198.51.100.5/boot.iso"}))
	info, err := client.VirtualMediaStatus(ctx)
	assertPortRefused(t, err)
	if info != nil {
		t.Errorf("VirtualMediaStatus = %+v with a refusal, want no status", info)
	}
	if got := count.requests.Load(); got != 0 {
		t.Errorf("the controller on the Redfish port got %d requests, want 0", got)
	}
	if got := count.foreign.Load(); got != 0 {
		t.Errorf("the controller on the Redfish port got the other's account %d times", got)
	}
}

// The standard IPMI port and 443 are one controller, whose account the
// Redfish fallback sends.
func TestIPMIClient_StandardPortUsesTheRedfishPort(t *testing.T) {
	for _, port := range []int{0, ipmiBMCPort} {
		host, tls, count := startCountingRedfish(t)
		client := newIPMIClient(&Config{
			Address:  host,
			Port:     port,
			Protocol: ProtocolIPMI,
			Username: redfishUser,
			Password: redfishPassword,
			TLS:      tls,
		}, slog.Default())
		t.Cleanup(func() { client.Close() })
		if err := client.ensureRedfishClient(); err != nil {
			t.Fatalf("port %d: ensureRedfishClient: %v", port, err)
		}
		rc, ok := client.redfishClient.(*redfishClient)
		if !ok {
			t.Fatalf("port %d: fallback client is %T", port, client.redfishClient)
		}
		if err := rc.ensureDiscovered(context.Background()); err != nil {
			t.Fatalf("port %d: discovery: %v", port, err)
		}
		if count.own.Load() == 0 || count.foreign.Load() != 0 {
			t.Errorf("port %d: requests with the account = %d, with another = %d; want some and 0",
				port, count.own.Load(), count.foreign.Load())
		}
	}
}

// MAC discovery of an IPMI controller on a nonstandard port stops at IPMI.
func TestDiscoverMACs_NonstandardIPMIPortNeverUsesTheRedfishPort(t *testing.T) {
	stubIPMIOEMHostMACUnsupported(t)
	host, tls, count := startCountingRedfish(t)
	_, err := DiscoverMACs(context.Background(), &Config{
		Address:  host,
		Port:     8623,
		Protocol: ProtocolIPMI,
		Username: altPortUser,
		Password: altPortPassword,
		TLS:      tls,
	}, newTestLogger())
	assertPortRefused(t, err)
	if got := count.requests.Load(); got != 0 {
		t.Errorf("the controller on the Redfish port got %d requests, want 0", got)
	}
}

// On a nonstandard Redfish port a PXE boot of an X10 board fails: the OEM
// command it needs is refused, and the firmware ignores the Redfish PATCH
// when the disk has a UEFI entry. The clear still goes out as a PATCH.
func TestRedfishClient_SetBootDevice_NonstandardPort(t *testing.T) {
	server, state := mockRedfishServer(t)
	t.Cleanup(server.Close)
	state.manufacturer = "Supermicro"
	state.model = "X10SDV-TP8F"
	client := newTestRedfishClient(t, server)
	t.Cleanup(func() { client.Close() })
	client.config = &Config{Address: "127.0.0.1", Port: 8443, Username: altPortUser, Password: altPortPassword}
	client.openIPMISession = func(context.Context, *Config, *slog.Logger) (ipmiSession, error) {
		t.Error("an IPMI session was opened on port 623")
		return newFakeIPMISession(), nil
	}

	err := client.SetBootDevice(context.Background(), BootDevicePXE, false)
	var boot ErrBootDevice
	if !errors.As(err, &boot) || boot.Device != string(BootDevicePXE) {
		t.Errorf("SetBootDevice(PXE) = %v, want ErrBootDevice", err)
	}
	assertPortRefused(t, err)
	if state.bootTarget != "Hdd" {
		t.Errorf("PATCH target = %q after the refusal, want the untouched Hdd", state.bootTarget)
	}

	// The clear is patched, and the OEM disable that never ran is reported.
	err = client.SetBootDevice(context.Background(), BootDeviceNone, false)
	if !errors.As(err, &boot) || boot.Device != string(BootDeviceNone) {
		t.Errorf("SetBootDevice(None) = %v, want ErrBootDevice", err)
	}
	assertPortRefused(t, err)
	if state.bootTarget != "None" || state.bootEnabled != bootOverrideDisabled {
		t.Errorf("clear = (%q, %q), want (None, Disabled)", state.bootTarget, state.bootEnabled)
	}
}

// The Supermicro boot override of a Redfish controller on a nonstandard port
// opens no IPMI session on 623. TCP port 623 is such a port too.
func TestVbootSmcOEMIPMI_NonstandardPortOpensNoSession(t *testing.T) {
	for _, port := range []int{8443, ipmiBMCPort} {
		assertOEMBootOpensNoSession(t, port)
	}
}

func assertOEMBootOpensNoSession(t *testing.T, port int) {
	t.Helper()
	opened := false
	rc := &redfishClient{
		config: &Config{Address: "127.0.0.1", Port: port, Protocol: ProtocolRedfish, Username: altPortUser, Password: altPortPassword},
		logger: slog.Default(),
		openIPMISession: func(context.Context, *Config, *slog.Logger) (ipmiSession, error) {
			opened = true
			return newFakeIPMISession(), nil
		},
	}
	for _, device := range []BootDevice{BootDevicePXE, BootDeviceNone} {
		err := newVbootSmcOEMIPMI(rc).SetBootDevice(context.Background(), device, false)
		var unsupported ErrBootOverrideUnsupported
		if !errors.As(err, &unsupported) {
			t.Errorf("%s: err = %v, want ErrBootOverrideUnsupported", device, err)
		}
	}
	if opened {
		t.Error("an IPMI session was opened on port 623")
	}
}
