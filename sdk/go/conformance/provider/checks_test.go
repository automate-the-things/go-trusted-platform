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

package provider

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport"
)

// fakeNode answers the SDK's calls in memory. A method without an answer
// succeeds with an empty response.
type fakeNode struct {
	mu      sync.Mutex
	calls   []string
	errs    map[string]error
	version *platformv1.GetVersionResponse
	health  *platformv1.GetHealthResponse
}

func newFakeNode() *fakeNode {
	return &fakeNode{
		errs:    map[string]error{},
		version: &platformv1.GetVersionResponse{Version: "v9.9.9", WireVersion: WireVersion},
		health: &platformv1.GetHealthResponse{
			Status:     platformv1.HealthStatus_HEALTH_STATUS_HEALTHY,
			Components: []*platformv1.ComponentHealth{{Name: "memory", Status: platformv1.HealthStatus_HEALTH_STATUS_HEALTHY}},
		},
	}
}

func (f *fakeNode) Invoke(_ context.Context, method string, _, reply any, _ ...grpc.CallOption) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := strings.TrimPrefix(method, "/platform.v1.")
	f.calls = append(f.calls, name)
	if err := f.errs[name]; err != nil {
		return err
	}
	switch out := reply.(type) {
	case *platformv1.GetVersionResponse:
		proto.Merge(out, f.version)
	case *platformv1.GetHealthResponse:
		proto.Merge(out, f.health)
	}
	return nil
}

func (f *fakeNode) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, errors.New("the suite opens no stream")
}

func (f *fakeNode) Connection() grpc.ClientConnInterface { return f }
func (f *fakeNode) Close() error                         { return nil }
func (f *fakeNode) IsConnected() bool                    { return true }
func (f *fakeNode) Target() string                       { return "fake" }

// run runs the platform's checks on the fake node. The transport is only the
// name the checks see: every call goes to the fake.
func (f *fakeNode) run(t *testing.T, name string) *Report {
	t.Helper()
	client := newFakeClient(t, f)
	suite := NewSuite()
	if err := suite.Add(PlatformChecks()...); err != nil {
		t.Fatalf("Add: %v", err)
	}
	return suite.Run(context.Background(), Target{
		Transport: name,
		Open: func(context.Context) (*Node, error) {
			return &Node{Transport: name, Client: client}, nil
		},
	})
}

func newFakeClient(t *testing.T, f *fakeNode) platform.Client {
	t.Helper()
	platform.RegisterProtocol(platform.ProtocolEmbedded,
		func(context.Context, *platform.Options) (transport.Adapter, error) { return f, nil })
	client, err := platform.NewClient(context.Background(), platform.WithOnlyProtocol(platform.ProtocolEmbedded))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func notConfiguredError(t *testing.T, service string) error {
	t.Helper()
	return reasonError(t, codes.Unavailable, service)
}

// reasonError is an error of the given code with the reason that a service is
// not configured.
func reasonError(t *testing.T, code codes.Code, service string) error {
	t.Helper()
	st, err := status.New(code, "any text").WithDetails(&errdetails.ErrorInfo{
		Reason:   reasonServiceNotConfigured,
		Domain:   errorInfoDomain,
		Metadata: map[string]string{"service": service},
	})
	if err != nil {
		t.Fatalf("WithDetails: %v", err)
	}
	return st.Err()
}

func find(t *testing.T, report *Report, check string) Result {
	t.Helper()
	for _, result := range report.Results {
		if result.Check == check {
			return result
		}
	}
	t.Fatalf("the report does not name %s", check)
	return Result{}
}

func TestPlatformChecks_PassOnGoodNode(t *testing.T) {
	report := newFakeNode().run(t, "grpc")
	if !report.Passed || report.Failed != 0 {
		t.Fatalf("Passed = %t, results = %+v", report.Passed, report.Results)
	}
	// Only the service without a client is skipped where every RPC is carried.
	if got := find(t, report, "service/ProvisioningGateway"); report.Skipped != 1 || got.Status != StatusSkipped {
		t.Errorf("skipped = %d, ProvisioningGateway = %+v", report.Skipped, got)
	}
}

func TestPlatformChecks_ContractNumber(t *testing.T) {
	for name, number := range map[string]uint32{"another": WireVersion + 1, "none": 0} {
		t.Run(name, func(t *testing.T) {
			node := newFakeNode()
			node.version.WireVersion = number
			report := node.run(t, "grpc")
			got := find(t, report, CheckContractNumber)
			if report.Passed || report.Failed != 1 || got.Status != StatusFailed {
				t.Fatalf("failed = %d, result = %+v", report.Failed, got)
			}
			if want := (&ContractNumberError{Got: number, Want: WireVersion}).Error(); got.Reason != want {
				t.Errorf("reason = %q, want %q", got.Reason, want)
			}
		})
	}
}

func TestPlatformChecks_NodeHealth(t *testing.T) {
	const (
		healthy  = platformv1.HealthStatus_HEALTH_STATUS_HEALTHY
		degraded = platformv1.HealthStatus_HEALTH_STATUS_DEGRADED
	)
	disk := []*platformv1.ComponentHealth{{Name: "disk", Status: degraded, Message: "full"}}
	tests := map[string]struct {
		check  string
		health *platformv1.GetHealthResponse
	}{
		"node degraded":               {CheckNodeHealth, &platformv1.GetHealthResponse{Status: degraded}},
		"node and component degraded": {CheckNodeHealth, &platformv1.GetHealthResponse{Status: degraded, Components: disk}},
		"component degraded":          {CheckComponents, &platformv1.GetHealthResponse{Status: healthy, Components: disk}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			node := newFakeNode()
			health := tt.health
			node.health = health
			got := find(t, node.run(t, "grpc"), tt.check)
			if got.Status != StatusFailed || !strings.Contains(got.Reason, "DEGRADED") {
				t.Errorf("result = %+v", got)
			}
			if len(health.GetComponents()) > 0 && !strings.Contains(got.Reason, "disk is DEGRADED full") {
				t.Errorf("the reason does not name the component: %q", got.Reason)
			}
		})
	}
}

func TestPlatformChecks_UnknownComponentIsNamed(t *testing.T) {
	node := newFakeNode()
	node.health.Components = []*platformv1.ComponentHealth{
		{Name: "disk", Status: platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED, Message: "no result"},
	}
	got := find(t, node.run(t, "grpc"), CheckComponents)
	if got.Status != StatusPassed || got.Reason != "disk is UNSPECIFIED no result" {
		t.Errorf("result = %+v", got)
	}
}

// A healthy summary says nothing about components the node did not send.
func TestPlatformChecks_NoComponentIsNotAPass(t *testing.T) {
	node := newFakeNode()
	node.health.Components = nil
	report := node.run(t, "mcp")
	if got := find(t, report, CheckNodeHealth); got.Status != StatusPassed {
		t.Errorf("node health = %+v, want passed", got)
	}
	got := find(t, report, CheckComponents)
	if got.Status != StatusSkipped || got.Reason != "the node sent the health of no component over mcp" {
		t.Errorf("component health = %+v, want skipped with a reason", got)
	}
}

func TestPlatformChecks_ServiceAnswers(t *testing.T) {
	tests := []struct {
		name, service, transport string
		err                      error
		want                     Status
	}{
		{"optional service not configured", "NTPService", "grpc", notConfiguredError(t, "ntp"), StatusPassed},
		{"hosting service not configured", "CAService", "grpc", notConfiguredError(t, "ca"), StatusFailed},
		{"the reason with an internal error", "NTPService", "rest", reasonError(t, codes.Internal, "ntp"), StatusFailed},
		{"the reason with an unknown error", "NTPService", "grpc", reasonError(t, codes.Unknown, "ntp"), StatusFailed},
		{"unavailable without the reason", "NTPService", "grpc", status.Error(codes.Unavailable, "service not configured"), StatusFailed},
		{"no permission", "CAService", "grpc", status.Error(codes.PermissionDenied, "no"), StatusPassed},
		{"optional service not ready", "IDevIDService", "grpc", status.Error(codes.FailedPrecondition, "no TPM"), StatusPassed},
		{"hosting service not ready", "CAService", "grpc", status.Error(codes.FailedPrecondition, "no CA"), StatusFailed},
		{"not signed in", "CAService", "grpc", status.Error(codes.Unauthenticated, "who"), StatusFailed},
		{"not registered", "NTPService", "grpc", status.Error(codes.Unimplemented, "unknown service"), StatusFailed},
		{"empty argument refused", "LUKSService", "grpc", status.Error(codes.InvalidArgument, "device"), StatusPassed},
		{"argument refused where none is missing", "NTPService", "grpc", status.Error(codes.InvalidArgument, "x"), StatusFailed},
		{"no IDevID on the node", "IDevIDService", "unix", status.Error(codes.NotFound, "IDevID not found"), StatusPassed},
		{"method of IDevID missing", "IDevIDService", "grpc", status.Error(codes.Unimplemented, "no route"), StatusFailed},
		{"IDevID refuses the argument", "IDevIDService", "grpc", status.Error(codes.InvalidArgument, "x"), StatusFailed},
		{"no tenant named", "InvitationService", "unix", status.Error(codes.InvalidArgument, "tenant ID is required"), StatusPassed},
		{"method of invitations missing", "InvitationService", "grpc", status.Error(codes.Unimplemented, "no method"), StatusFailed},
		{"REST route missing", "NTPService", "rest", status.Error(codes.Unimplemented, "no route"), StatusFailed},
		{"REST route of a hosting service missing", "CAService", "rest", status.Error(codes.Unimplemented, "no route"), StatusFailed},
		{"invitations not found", "InvitationService", "grpc", status.Error(codes.NotFound, "x"), StatusFailed},
		{"not found where all have an answer", "NTPService", "grpc", status.Error(codes.NotFound, "x"), StatusFailed},
		{"internal error", "NTPService", "grpc", status.Error(codes.Internal, "x"), StatusFailed},
		{"optional and unavailable over quic", "NTPService", "quic", status.Error(codes.Unavailable, "x"), StatusSkipped},
		{"hosting and unavailable over quic", "CAService", "quic", status.Error(codes.Unavailable, "x"), StatusFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := newFakeNode()
			node.errs[tt.service+"/"+questions[tt.service].method] = tt.err
			got := find(t, node.run(t, tt.transport), serviceCheckPrefix+tt.service)
			if got.Status != tt.want || got.Reason == "" {
				t.Errorf("result = %+v, want status %s and a reason", got, tt.want)
			}
		})
	}
}

// Exactly the five reads that a node is known not to serve over REST are
// skipped there. A node whose router has no route at all fails every other one.
func TestPlatformChecks_SkipsTheFiveReadsWithoutARESTRoute(t *testing.T) {
	noRoute := []string{"EABService", "GatewayService", "IDevIDService", "InvitationService", "OverlayService"}
	node := newFakeNode()
	for service, q := range questions {
		if service != "PlatformDaemon" {
			node.errs[service+"/"+q.method] = status.Error(codes.Unimplemented, "no route")
		}
	}
	report := node.run(t, "rest")
	for service, q := range questions {
		got := find(t, report, serviceCheckPrefix+service)
		switch {
		case slices.Contains(noRoute, service):
			want := "a node does not serve " + q.method + " of " + service + " over rest; ask on grpc, unix"
			if got.Status != StatusSkipped || got.Reason != want {
				t.Errorf("result = %+v, want skipped: %s", got, want)
			}
		case service == "PlatformDaemon":
			if got.Status != StatusPassed {
				t.Errorf("result = %+v, want passed", got)
			}
		case q.unaskable != "" || !slices.Contains(q.transports, "rest") && len(q.transports) != 0:
			if got.Status != StatusSkipped {
				t.Errorf("result = %+v, want skipped", got)
			}
		default:
			if got.Status != StatusFailed {
				t.Errorf("result = %+v, want failed", got)
			}
		}
	}
}

// A node that went away is a failure even on a transport that cannot say why a
// service is unavailable.
func TestPlatformChecks_GoneNodeIsNotSkipped(t *testing.T) {
	node := newFakeNode()
	gone := status.Error(codes.Unavailable, "connection refused")
	for service, q := range questions {
		node.errs[service+"/"+q.method] = gone
	}
	report := node.run(t, "quic")
	if got := find(t, report, "service/NTPService"); got.Status != StatusFailed {
		t.Errorf("result = %+v", got)
	}
	if got := find(t, report, CheckNodeAnswers); got.Status != StatusFailed || report.Passed {
		t.Errorf("result = %+v, Passed = %t", got, report.Passed)
	}
}

func TestQuestions_CoverTheContract(t *testing.T) {
	services := contractServices()
	if len(services) == 0 {
		t.Fatal("the descriptors name no service")
	}
	for _, service := range services {
		if _, ok := questions[service]; !ok {
			t.Errorf("questions has no entry for %s", service)
		}
	}
	for service := range questions {
		if !slices.Contains(services, service) {
			t.Errorf("questions asks %s, which the contract does not have", service)
		}
	}
	for _, service := range HostingServices {
		if q, ok := questions[service]; !ok || q.unaskable != "" || len(q.transports) != 0 {
			t.Errorf("HostingServices names %s, which cannot be asked on every transport", service)
		}
	}
}

// Every call of the suite must be a read. An entry here says that somebody
// looked at the server's handler: a name such as GetNonce reads like a read
// and is none.
func TestPlatformChecks_OnlyRead(t *testing.T) {
	reads := map[string]bool{
		"GetCAInfo": true, "GetCapabilities": true, "GetConfig": true, "GetGatewayStatus": true,
		"GetHealth": true, "GetIDevIDInfo": true, "GetOverlayStatus": true, "GetProxyStatus": true,
		"GetStats": true, "GetStatus": true, "GetVersion": true, "ListBridges": true,
		"ListCredentials": true, "ListDevices": true, "ListInvitations": true, "ListKeys": true,
		"ListManifests": true, "ListObjects": true, "ListPorts": true, "ListSessions": true,
		"ListTemplates": true, "ListTenants": true, "ListVMs": true, "ListZones": true,
		"PowerStatus": true, "Status": true,
	}
	node := newFakeNode()
	node.run(t, "grpc")
	for _, call := range node.calls {
		if !reads[path.Base(call)] {
			t.Errorf("the suite calls %s, which is not a known read", call)
		}
	}
	for service, q := range questions {
		if q.unaskable == "" && !slices.Contains(node.calls, service+"/"+q.method) {
			t.Errorf("the check of %s did not call %s", service, q.method)
		}
	}
}
