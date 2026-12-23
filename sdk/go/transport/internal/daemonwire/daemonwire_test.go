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

package daemonwire

import (
	"errors"
	"fmt"
	"testing"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestServiceName(t *testing.T) {
	for typ, want := range serviceNames {
		got, err := ServiceName(&platformv1.GetServiceStatusRequest{Service: typ})
		if err != nil || got != want {
			t.Errorf("ServiceName(%s) = %q, %v; want %q", typ, got, err, want)
		}
		if back := serviceTypeOf(want); back != typ {
			t.Errorf("serviceTypeOf(%q) = %s; want %s", want, back, typ)
		}
	}
	var unknown ErrUnknownServiceType
	if _, err := ServiceName(&platformv1.GetServiceStatusRequest{}); !errors.As(err, &unknown) {
		t.Errorf("an unspecified service: got %v, want ErrUnknownServiceType", err)
	}
}

func TestListFilter(t *testing.T) {
	if types, statuses := ListFilter(&platformv1.ListServicesRequest{}); types != nil || statuses != nil {
		t.Errorf("an unfiltered list: %v %v", types, statuses)
	}
	types, statuses := ListFilter(&platformv1.ListServicesRequest{
		Types: []platformv1.ServiceType{
			platformv1.ServiceType_SERVICE_TYPE_TPM,
			platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED,
			platformv1.ServiceType(99),
		},
		Statuses: []platformv1.ServiceStatus{
			platformv1.ServiceStatus_SERVICE_STATUS_RUNNING,
			platformv1.ServiceStatus_SERVICE_STATUS_UNSPECIFIED,
		},
	})
	wantTypes := []string{"tpm", "SERVICE_TYPE_UNSPECIFIED", "99"}
	wantStatuses := []string{"running", "SERVICE_STATUS_UNSPECIFIED"}
	if fmt.Sprint(types) != fmt.Sprint(wantTypes) || fmt.Sprint(statuses) != fmt.Sprint(wantStatuses) {
		t.Errorf("ListFilter = %v %v; want %v %v", types, statuses, wantTypes, wantStatuses)
	}
}

func TestRecordServiceInfo(t *testing.T) {
	started := time.Unix(1_700_000_000, 0)
	info, err := Record{
		Name: "tpm", Status: "running", StartedAt: started, Uptime: "1h2m5s",
		StartCount: 2, StopCount: 1, LastError: "boom",
	}.ServiceInfo()
	if err != nil {
		t.Fatal(err)
	}
	if info.GetType() != platformv1.ServiceType_SERVICE_TYPE_TPM ||
		info.GetStatus() != platformv1.ServiceStatus_SERVICE_STATUS_RUNNING ||
		info.GetHealth() != platformv1.HealthStatus_HEALTH_STATUS_HEALTHY ||
		info.GetUptimeSeconds() != 3725 ||
		!info.GetStartedAt().AsTime().Equal(started) {
		t.Errorf("unexpected ServiceInfo %v", info)
	}
	md := info.GetMetadata()
	if md["start_count"] != "2" || md["stop_count"] != "1" || md["last_error"] != "boom" {
		t.Errorf("unexpected metadata %v", md)
	}

	never, err := Record{Name: "dns", Status: "stopped"}.ServiceInfo()
	if err != nil {
		t.Fatal(err)
	}
	if never.GetStartedAt() != nil || never.GetUptimeSeconds() != 0 ||
		never.GetHealth() != platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED {
		t.Errorf("a service never started: %v", never)
	}
	if _, has := never.GetMetadata()["last_error"]; has {
		t.Error("no last_error is reported when there is none")
	}

	var bad ErrBadUptime
	if _, err := ListResponse([]Record{{Name: "tpm", Uptime: "soon"}}); !errors.As(err, &bad) {
		t.Errorf("an unparsable uptime: got %v, want ErrBadUptime", err)
	}
}

func TestHealth(t *testing.T) {
	cases := map[platformv1.ServiceStatus]platformv1.HealthStatus{
		platformv1.ServiceStatus_SERVICE_STATUS_RUNNING:  platformv1.HealthStatus_HEALTH_STATUS_HEALTHY,
		platformv1.ServiceStatus_SERVICE_STATUS_ERROR:    platformv1.HealthStatus_HEALTH_STATUS_UNHEALTHY,
		platformv1.ServiceStatus_SERVICE_STATUS_STARTING: platformv1.HealthStatus_HEALTH_STATUS_DEGRADED,
		platformv1.ServiceStatus_SERVICE_STATUS_STOPPING: platformv1.HealthStatus_HEALTH_STATUS_DEGRADED,
		platformv1.ServiceStatus_SERVICE_STATUS_STOPPED:  platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED,
	}
	for s, want := range cases {
		if got := health(s); got != want {
			t.Errorf("health(%s) = %s; want %s", s, got, want)
		}
	}
}
