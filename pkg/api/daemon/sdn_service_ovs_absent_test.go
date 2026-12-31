package daemon

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The daemon builds a zero-value SDNService (no OVS client, no maps) when
// no OVS socket is configured. Its SDN calls must answer Unavailable, not
// panic and drop the REST connection (#2043).
func TestSDNService_ListBridges_NoOVSClientIsUnavailable(t *testing.T) {
	s := &SDNService{}
	_, err := s.ListBridges(context.Background(), &platformv1.ListBridgesRequest{})
	if got := status.Code(err); got != codes.Unavailable {
		t.Fatalf("ListBridges without an OVS client: code %v (%v), want Unavailable", got, err)
	}
}

// A configured socket that does not exist fails at once as Unavailable.
func TestSDNService_ListBridges_AbsentSocketIsUnavailable(t *testing.T) {
	client, err := ovs.NewClient(filepath.Join(t.TempDir(), "db.sock"))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()
	s, err := NewSDNService("unused", WithOVSClient(client))
	if err != nil {
		t.Fatalf("NewSDNService: %v", err)
	}

	start := time.Now()
	_, err = s.ListBridges(context.Background(), &platformv1.ListBridgesRequest{})
	if got := status.Code(err); got != codes.Unavailable {
		t.Fatalf("ListBridges on an absent socket: code %v (%v), want Unavailable", got, err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("ListBridges took %v on an absent socket", elapsed)
	}
}

// A daemon without a switch knows the system tenant: its caller gets
// Unavailable from the RPCs that change a port, and another tenant's is refused.
func TestSDNService_HostPorts_NoOVSClientKnowsTheSystemTenant(t *testing.T) {
	config := testConfig(filepath.Join(t.TempDir(), "platformd.sock"))
	config.PlatformTenantID = "system"
	d, err := New(config)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = d.ForceStop() }()

	calls := map[string]func(context.Context) error{
		"DeletePort": func(ctx context.Context) error {
			_, err := d.sdnService.DeletePort(ctx, &platformv1.DeletePortRequest{BridgeId: "br0", PortId: "port0"})
			return err
		},
		"SetPortState": func(ctx context.Context) error {
			_, err := d.sdnService.SetPortState(ctx, &platformv1.SetPortStateRequest{BridgeId: "br0", PortId: "port0", AdminState: "up"})
			return err
		},
	}
	for name, call := range calls {
		for caller, want := range map[string]codes.Code{"system": codes.Unavailable, "acme": codes.PermissionDenied} {
			if got := status.Code(call(tenantCallerCtx(caller))); got != want {
				t.Errorf("%s by tenant %s: code %v, want %v", name, caller, got, want)
			}
		}
	}
}

// A disabled policy installs no flows, so it is recorded without OVS.
func TestSDNService_ApplyPolicy_DisabledNeedsNoOVS(t *testing.T) {
	s := &SDNService{}
	resp, err := s.ApplyPolicy(context.Background(), &platformv1.ApplyPolicyRequest{
		Config: &platformv1.PolicyConfig{
			Name:     "e2e-disabled",
			Type:     platformv1.PolicyType_POLICY_TYPE_ACL,
			Priority: 100,
			Enabled:  false,
		},
	})
	if err != nil {
		t.Fatalf("ApplyPolicy disabled without OVS: %v", err)
	}
	if resp.GetPolicy().GetConfig().GetName() != "e2e-disabled" {
		t.Fatalf("policy not returned: %+v", resp.GetPolicy())
	}
	if resp.GetPolicy().GetStatus() != platformv1.PolicyStatus_POLICY_STATUS_INACTIVE {
		t.Fatalf("disabled policy status %v, want inactive", resp.GetPolicy().GetStatus())
	}
	got, err := s.GetPolicy(context.Background(), &platformv1.GetPolicyRequest{PolicyId: resp.GetPolicy().GetId()})
	if err != nil {
		t.Fatalf("GetPolicy after a disabled apply: %v", err)
	}
	if got.GetPolicy().GetConfig().GetEnabled() {
		t.Fatal("recorded policy is enabled")
	}
}

// An enabled policy needs the switch: without an OVS client it is refused
// as Unavailable and nothing is recorded.
func TestSDNService_ApplyPolicy_EnabledNoOVSClientIsUnavailable(t *testing.T) {
	s := &SDNService{}
	_, err := s.ApplyPolicy(context.Background(), &platformv1.ApplyPolicyRequest{
		Config: &platformv1.PolicyConfig{
			Name:     "e2e-enabled",
			Type:     platformv1.PolicyType_POLICY_TYPE_ACL,
			Priority: 100,
			Enabled:  true,
		},
	})
	if got := status.Code(err); got != codes.Unavailable {
		t.Fatalf("ApplyPolicy enabled without OVS: code %v (%v), want Unavailable", got, err)
	}
	if len(s.policies) != 0 {
		t.Fatalf("a refused apply recorded %d policies", len(s.policies))
	}
}
