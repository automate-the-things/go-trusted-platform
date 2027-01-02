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

package cluster

import (
	"context"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
)

// switchOVSClient answers the two flow queries as the OVS client does:
// ListFlows leaves the match out, and GetFlowStats prints it in the switch's
// own form.
type switchOVSClient struct {
	*mockOVSClient
	printed map[string]string
}

func (c *switchOVSClient) ListFlows(ctx context.Context, bridgeName string) ([]*ovs.Flow, error) {
	flows, err := c.mockOVSClient.ListFlows(ctx, bridgeName)
	if err != nil {
		return nil, err
	}
	listed := make([]*ovs.Flow, 0, len(flows))
	for _, f := range flows {
		listed = append(listed, &ovs.Flow{Table: f.Table, Priority: f.Priority, Cookie: f.Cookie})
	}
	return listed, nil
}

func (c *switchOVSClient) GetFlowStats(ctx context.Context, bridgeName string, match string) ([]*ovs.Flow, error) {
	flows, err := c.mockOVSClient.GetFlowStats(ctx, bridgeName, match)
	if err != nil {
		return nil, err
	}
	stats := make([]*ovs.Flow, 0, len(flows))
	for _, f := range flows {
		stat := *f
		if printed, ok := c.printed[f.Match]; ok {
			stat.Match = printed
		}
		stats = append(stats, &stat)
	}
	return stats, nil
}

func newSwitchSync(t *testing.T, flows ...*FlowState) (*quicbaasSynchronizer, *switchOVSClient) {
	t.Helper()
	stateManager := newMockStateManager()
	seedBridge964(t, stateManager, "bridge-1", "br0", 1)
	for _, flow := range flows {
		flow.BridgeID = "bridge-1"
		if err := stateManager.CreateFlow(context.Background(), flow); err != nil {
			t.Fatalf("seed flow %s: %v", flow.ID, err)
		}
	}
	client := &switchOVSClient{mockOVSClient: newMockOVSClient(), printed: map[string]string{}}
	client.bridges["br0"] = &ovs.Bridge{Name: "br0"}
	syncer := NewOVSSynchronizer(stateManager, client, createTestLogger(),
		WithRetryConfig(time.Millisecond, 0, 1.0),
		WithReconcileOnStartup(false),
		WithNodeID(1),
	)
	return syncer.(*quicbaasSynchronizer), client
}

func wantReconciled(t *testing.T, s *quicbaasSynchronizer, want int) {
	t.Helper()
	got, err := s.reconcileFlows(context.Background())
	if err != nil {
		t.Fatalf("reconcileFlows() error = %v", err)
	}
	if got != want {
		t.Fatalf("reconcileFlows() installed %d flows, want %d", got, want)
	}
}

// cookielessFlows differ from the switch's flow, and from each other, in one
// part of the identity at a time.
func cookielessFlows() []*FlowState {
	ipv4 := uint16(0x0800)
	return []*FlowState{
		{ID: "match", Table: 0, Priority: 100, Match: &FlowMatch{EthType: &ipv4, IPv4Dst: "198.18.2.3/16"}},
		{ID: "priority", Table: 0, Priority: 200, Match: &FlowMatch{EthType: &ipv4, IPv4Dst: "198.18.2.3/16"}},
		{ID: "table", Table: 1, Priority: 100, Match: &FlowMatch{EthType: &ipv4, IPv4Dst: "198.18.2.3/16"}},
		{ID: "any", Table: 0, Priority: 100, Match: nil},
	}
}

func TestReconcileFlows_FlowsWithoutACookieAreInstalled(t *testing.T) {
	s, client := newSwitchSync(t, cookielessFlows()...)
	client.flows["br0"] = []*ovs.Flow{{Table: 0, Priority: 0, Actions: "NORMAL", Cookie: "0x0"}}

	wantReconciled(t, s, 4)

	if got := len(client.flows["br0"]); got != 5 {
		t.Errorf("the switch holds %d flows, want 5", got)
	}
}

func TestReconcileFlows_SecondRunInstallsNothing(t *testing.T) {
	flows := append(cookielessFlows(), &FlowState{ID: "cookie", Priority: 7, Cookie: 0x2a})
	s, client := newSwitchSync(t, flows...)
	// The switch clears the host bits and prints the fields in its own order.
	client.printed["dl_type=0x0800,nw_dst=198.18.2.3/16"] = "nw_dst=198.18.0.0/16,dl_type=0x0800"

	wantReconciled(t, s, 5)
	wantReconciled(t, s, 0)

	if got := len(client.addFlowCalls); got != 5 {
		t.Errorf("AddFlow was called %d times, want 5", got)
	}
}

func TestReconcileFlows_SameIdentityIsInstalledOnce(t *testing.T) {
	s, _ := newSwitchSync(t,
		&FlowState{ID: "a", Priority: 5},
		&FlowState{ID: "b", Priority: 5},
	)

	wantReconciled(t, s, 1)
}

func TestReconcileFlows_MatchQueryFailureInstallsNothing(t *testing.T) {
	s, client := newSwitchSync(t, cookielessFlows()...)
	client.getFlowStatsErr = errInjected964{op: "flow stats"}

	wantReconciled(t, s, 0)
}
