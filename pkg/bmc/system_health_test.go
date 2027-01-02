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
	"net/http"
	"net/http/httptest"
	"testing"
)

// serveSystemHealth starts the mock Redfish server with the given Status of
// its ComputerSystem and returns a client of it.
func serveSystemHealth(t *testing.T, status redfishStatus) *redfishClient {
	t.Helper()
	mux, _ := mockRedfishMux(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redfish/v1/Systems/1" {
			writeJSON(w, redfishSystem{Manufacturer: "TestVendor", PowerState: "On", Status: status})
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return newTestRedfishClient(t, server)
}

func TestRedfishClient_GetSystemInfo_Health(t *testing.T) {
	for reported, want := range map[string]string{
		"OK":       "ok",
		"Warning":  "warning",
		"Critical": "critical",
	} {
		t.Run(reported, func(t *testing.T) {
			client := serveSystemHealth(t, redfishStatus{State: "Enabled", Health: reported})
			info, err := client.GetSystemInfo(context.Background())
			if err != nil {
				t.Fatalf("GetSystemInfo: %v", err)
			}
			if info.Health != want {
				t.Errorf("Health = %q, want %q", info.Health, want)
			}
		})
	}
}

func TestRedfishClient_GetSystemInfo_NoHealthIsUnknown(t *testing.T) {
	for name, status := range map[string]redfishStatus{
		"no status":     {},
		"state only":    {State: "Enabled"},
		"unknown value": {State: "Enabled", Health: "Degraded"},
	} {
		t.Run(name, func(t *testing.T) {
			info, err := serveSystemHealth(t, status).GetSystemInfo(context.Background())
			if err != nil {
				t.Fatalf("GetSystemInfo: %v", err)
			}
			if info.Health != "unknown" {
				t.Errorf("Health = %q, want unknown", info.Health)
			}
		})
	}
}

// Get Sensor Reading responses of a threshold sensor: raw value, flags,
// threshold comparison status.
var (
	readingOK       = []byte{0x2A, 0xC0, 0x00}
	readingWarning  = []byte{0x2A, 0xC0, 0x08}
	readingCritical = []byte{0x2A, 0xC0, 0x10}
	readingInvalid  = []byte{0x00, 0xE0, 0x00}
)

// sensorHealthSession serves one threshold sensor per reading, and the
// commands GetSystemInfo sends before it reads the sensors.
func sensorHealthSession(readings ...[]byte) *fakeIPMISession {
	chain := make(map[uint16]sdrEntry, len(readings))
	bySensor := make(map[byte][]byte, len(readings))
	for i, reading := range readings {
		id, next := uint16(i), uint16(i+1)
		if i == len(readings)-1 {
			next = 0xFFFF
		}
		number := byte(0x10 + i)
		chain[id] = sdrEntry{next: next, record: fullSDR(id, number, 1, 1, "Temp")}
		bySensor[number] = reading
	}
	fake := sdrSession(chain, bySensor)
	fake.responses[ipmiKey(netFnApp, cmdGetDeviceID)] = deviceIDResponse(ianaSupermicro)
	fake.responses[ipmiKey(netFnChassis, cmdChassisStatus)] = []byte{0x01, 0x00, 0x00}
	return fake
}

func TestIPMIClient_GetSystemInfo_HealthIsTheWorstReading(t *testing.T) {
	tests := []struct {
		name     string
		readings [][]byte
		want     string
	}{
		{"all ok", [][]byte{readingOK, readingOK}, "ok"},
		{"a warning", [][]byte{readingOK, readingWarning, readingOK}, "warning"},
		{"critical before warning", [][]byte{readingOK, readingCritical, readingWarning}, "critical"},
		{"critical after warning", [][]byte{readingWarning, readingCritical}, "critical"},
		{"an empty slot does not count", [][]byte{readingInvalid, readingOK}, "ok"},
		{"no valid reading", [][]byte{readingInvalid, readingInvalid}, "unknown"},
		{"no sensors", nil, "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := oemTestClient(sensorHealthSession(tt.readings...)).GetSystemInfo(context.Background())
			if err != nil {
				t.Fatalf("GetSystemInfo: %v", err)
			}
			if info.Health != tt.want {
				t.Errorf("Health = %q, want %q", info.Health, tt.want)
			}
		})
	}
}

func TestIPMIClient_GetSystemInfo_FailedSensorReadIsUnknown(t *testing.T) {
	check := func(t *testing.T, ctx context.Context, fake *fakeIPMISession) {
		t.Helper()
		info, err := oemTestClient(fake).GetSystemInfo(ctx)
		if err != nil {
			t.Fatalf("a failed sensor read failed the verb: %v", err)
		}
		if info.Health != "unknown" {
			t.Errorf("Health = %q, want unknown", info.Health)
		}
		if info.PowerState != PowerStateOn {
			t.Errorf("PowerState = %q, want the rest of the answer", info.PowerState)
		}
	}
	t.Run("the sensor repository fails", func(t *testing.T) {
		fake := sensorHealthSession(readingOK)
		fake.errs[ipmiKey(netFnStorage, cmdGetSDRRepositoryInfo)] = errIPMIPathsTransport
		check(t, context.Background(), fake)
	})
	t.Run("every sensor fails", func(t *testing.T) {
		fake := sensorHealthSession(readingOK)
		fake.errs[ipmiKey(netFnSensorEvent, cmdGetSensorReading)] = errIPMIPathsTransport
		check(t, context.Background(), fake)
	})
	t.Run("the time limit passes between two sensors", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fake := sensorHealthSession(readingOK, readingCritical)
		fake.handlers[ipmiKey(netFnSensorEvent, cmdGetSensorReading)] = func([]byte) ([]byte, error) {
			cancel()
			return readingOK, nil
		}
		check(t, ctx, fake)
	})
}
