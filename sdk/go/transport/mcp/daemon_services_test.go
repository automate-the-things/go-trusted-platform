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

package mcp

import (
	"errors"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const getServiceStatusMethod = platformv1.PlatformDaemon_GetServiceStatus_FullMethodName

// TestDaemonGetServiceSendsName proves GetServiceStatus reaches the daemon's
// platform_daemon_get_service tool as {"name": <service>}, the argument the
// tool reads, not the ServiceType enum (#3381).
func TestDaemonGetServiceSendsName(t *testing.T) {
	build, ok := mcpArgBuilders[getServiceStatusMethod]
	if !ok {
		t.Fatal("no argument builder registered for GetServiceStatus")
	}
	args, err := build(&platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_DNS})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(args) != 1 || args["name"] != "dns" {
		t.Fatalf("args = %v, want map[name:dns]", args)
	}
}

func TestDaemonGetServiceRefusesUnknownType(t *testing.T) {
	for _, svc := range []platformv1.ServiceType{
		platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED,
		platformv1.ServiceType(999),
	} {
		_, err := buildDaemonGetServiceArgs(&platformv1.GetServiceStatusRequest{Service: svc})
		var unknown ErrUnknownDaemonService
		if !errors.As(err, &unknown) {
			t.Fatalf("%v: err = %v, want ErrUnknownDaemonService", svc, err)
		}
		if !strings.Contains(err.Error(), svc.String()) {
			t.Errorf("%v: error %q does not name the service", svc, err)
		}
	}
	if _, err := buildDaemonGetServiceArgs(&platformv1.ListServicesRequest{}); err == nil {
		t.Error("wrong args type accepted")
	}
}

// TestDaemonGetServiceWrapsRecord proves the bare record the daemon answers
// (mcpServiceInfoMap) comes back as GetServiceStatusResponse.Service.
func TestDaemonGetServiceWrapsRecord(t *testing.T) {
	decode, ok := mcpReplyDecoders[getServiceStatusMethod]
	if !ok {
		t.Fatal("no reply decoder registered for GetServiceStatus")
	}
	started := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	result := map[string]interface{}{
		"name":       "dns",
		"status":     "running",
		"startCount": 2,
		"stopCount":  1,
		"startedAt":  started.UnixMilli(),
		"uptime":     "1h2m3s",
		"lastError":  "boom",
	}
	var reply platformv1.GetServiceStatusResponse
	if err := decode(result, &reply); err != nil {
		t.Fatalf("decode: %v", err)
	}
	svc := reply.GetService()
	if svc == nil {
		t.Fatal("reply has no service")
	}
	if svc.GetName() != "dns" || svc.GetType() != platformv1.ServiceType_SERVICE_TYPE_DNS {
		t.Errorf("name/type = %q/%v", svc.GetName(), svc.GetType())
	}
	if svc.GetStatus() != platformv1.ServiceStatus_SERVICE_STATUS_RUNNING ||
		svc.GetHealth() != platformv1.HealthStatus_HEALTH_STATUS_HEALTHY {
		t.Errorf("status/health = %v/%v", svc.GetStatus(), svc.GetHealth())
	}
	if !svc.GetStartedAt().AsTime().Equal(started) {
		t.Errorf("startedAt = %v, want %v", svc.GetStartedAt().AsTime(), started)
	}
	if svc.GetUptimeSeconds() != 3723 {
		t.Errorf("uptime = %d, want 3723", svc.GetUptimeSeconds())
	}
	md := svc.GetMetadata()
	if md["start_count"] != "2" || md["stop_count"] != "1" || md["last_error"] != "boom" {
		t.Errorf("metadata = %v", md)
	}
}

func TestDaemonGetServiceDecodeErrors(t *testing.T) {
	var reply platformv1.GetServiceStatusResponse
	err := decodeDaemonGetServiceResult(map[string]interface{}{"name": "dns", "uptime": "soon"}, &reply)
	var bad ErrUnmarshalFailed
	if !errors.As(err, &bad) {
		t.Errorf("bad uptime: err = %v, want ErrUnmarshalFailed", err)
	}
	if err := decodeDaemonGetServiceResult(map[string]interface{}{}, &platformv1.ListServicesResponse{}); err == nil {
		t.Error("wrong reply type accepted")
	}
}
