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

package sdn

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// GetNetworkTopology pages the configured topology by host as the daemon
// does: a link is on the page of each of its hosts.
func (s *fakeSDN) GetNetworkTopology(_ context.Context, req *platformv1.GetNetworkTopologyRequest) (*platformv1.GetNetworkTopologyResponse, error) {
	resp, err := reply(s.rec, "GetNetworkTopology", req, &platformv1.GetNetworkTopologyResponse{Topology: &platformv1.NetworkTopology{}})
	if err != nil {
		return nil, err
	}
	all, size, page := resp.GetTopology(), int(req.GetPagination().GetPageSize()), int(req.GetPagination().GetPage())
	start := min((page-1)*size, len(all.GetHosts()))
	out := &platformv1.NetworkTopology{
		Hosts: all.GetHosts()[start:min(start+size, len(all.GetHosts()))],
		Pagination: &platformv1.PaginationResponse{
			Page: uint32(page), PageSize: uint32(size),
			TotalPages: uint32((len(all.GetHosts()) + size - 1) / size), TotalItems: uint64(len(all.GetHosts())),
		},
	}
	for _, l := range all.GetLinks() {
		for _, h := range out.Hosts {
			if h.GetId() == l.GetA().GetHostId() || h.GetId() == l.GetB().GetHostId() {
				out.Links = append(out.Links, l)
				break
			}
		}
	}
	return &platformv1.GetNetworkTopologyResponse{Topology: out}, nil
}

// twoHostTopology is a host that answers, one that does not, one that never
// had a record, a link between the first two and an open one.
func twoHostTopology() *platformv1.GetNetworkTopologyResponse {
	count := func(n uint32) *uint32 { return &n }
	readAt := timestamppb.New(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	return &platformv1.GetNetworkTopologyResponse{Topology: &platformv1.NetworkTopology{
		Hosts: []*platformv1.TopologyHost{
			{Id: "1", Name: "host-1", State: platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_ANSWERING, ReadAt: readAt,
				Bridges: []*platformv1.TopologyBridge{{Id: "u1", Name: "br-int", PortCount: count(2), FlowCount: count(0),
					Ports: []*platformv1.TopologyPort{
						{Id: "p1", Name: "tap-1", Type: "system", Status: platformv1.PortStatus_PORT_STATUS_UP, Vlan: 12,
							InstanceId: "vm-1", InstanceKind: "vm", TenantId: "tenant-a"},
						{Id: "p2", Name: "vxlan0", Type: "vxlan"},
					}}}},
			{Id: "2", Name: "host-2", State: platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_NOT_ANSWERING, ReadAt: readAt,
				Bridges: []*platformv1.TopologyBridge{{Id: "u2", Name: "br-far"}}},
			{Id: "3", State: platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_NOT_ANSWERING},
		},
		Links: []*platformv1.TopologyLink{
			{Kind: platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_OVERLAY, Segment: 100012,
				State: platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_UP,
				A:     &platformv1.TopologyLinkEnd{HostId: "1", Bridge: "br-int", Port: "vxlan0", Address: "192.0.2.1"},
				B:     &platformv1.TopologyLinkEnd{HostId: "2", Bridge: "br-far", Port: "vxlan0", Address: "192.0.2.2"}},
			{Kind: platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_PATCH,
				State: platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_OPEN,
				A:     &platformv1.TopologyLinkEnd{HostId: "2", Bridge: "br-far", Port: "patch-a"},
				B:     &platformv1.TopologyLinkEnd{HostId: "2", Port: "patch-b"}},
		},
	}}
}

// topologyTable runs the command as a table and returns what it printed.
func topologyTable(t *testing.T, flags *cli.CommonFlags, args ...string) (string, error) {
	t.Helper()
	cmd, out := NewTopologyCommand(func() *cli.CommonFlags { return flags }), &bytes.Buffer{}
	cmd.SetOut(out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestTopology_Output(t *testing.T) {
	t.Run("table", func(t *testing.T) {
		rec, flags := startSDNServer(t, cli.OutputFormatTable)
		rec.respond("GetNetworkTopology", twoHostTopology())
		out, err := topologyTable(t, flags)
		require.NoError(t, err)
		assert.Equal(t, `HOST  NAME    STATE          READ AT
1     host-1  answering      2026-01-02T03:04:05Z
2     host-2  not_answering  2026-01-02T03:04:05Z
3     -       not_answering  never

HOST  BRIDGE  PORTS  FLOWS
1     br-int  2      0
2     br-far  -      -

HOST  BRIDGE  PORT    TYPE    STATE    VLAN  KIND  INSTANCE  TENANT
1     br-int  tap-1   system  up       12    vm    vm-1      tenant-a
1     br-int  vxlan0  vxlan   unknown  -     -     -         -

LINK     SEGMENT  STATE  END A                        END B
overlay  100012   up     1/br-int/vxlan0 (192.0.2.1)  2/br-far/vxlan0 (192.0.2.2)
patch    -        open   2/br-far/patch-a             2/?/patch-b
`, out)
	})

	for format, unmarshal := range map[cli.OutputFormat]func([]byte, any) error{
		cli.OutputFormatJSON: json.Unmarshal,
		cli.OutputFormatYAML: yaml.Unmarshal,
	} {
		t.Run(string(format), func(t *testing.T) {
			rec, flags := startSDNServer(t, format)
			rec.respond("GetNetworkTopology", twoHostTopology())
			out, err := captureStdout(t, func() error { return runTopology(&cobra.Command{}, flags, "") })
			require.NoError(t, err)
			var got map[string]any
			require.NoError(t, unmarshal([]byte(out), &got), out)
			assert.Len(t, got["hosts"], 3)
			assert.Len(t, got["links"], 2)
			for _, text := range []string{"host-1", "br-int", "tap-1", "vm-1", "tenant-a", "192.0.2.2", "patch-b"} {
				assert.Contains(t, out, text)
			}
		})
	}
}

// Every page is read, and a link between hosts of two pages is shown once.
func TestTopology_ReadsEveryPage(t *testing.T) {
	topo := &platformv1.NetworkTopology{}
	for i := range 2*topologyPageSize + 1 {
		topo.Hosts = append(topo.Hosts, &platformv1.TopologyHost{Id: fmt.Sprintf("n%03d", i)})
	}
	topo.Links = []*platformv1.TopologyLink{{
		Kind: platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_OVERLAY,
		A:    &platformv1.TopologyLinkEnd{HostId: "n000"}, B: &platformv1.TopologyLinkEnd{HostId: "n200"},
	}}
	rec, flags := startSDNServer(t, cli.OutputFormatJSON)
	rec.respond("GetNetworkTopology", &platformv1.GetNetworkTopologyResponse{Topology: topo})

	out, err := captureStdout(t, func() error { return runTopology(&cobra.Command{}, flags, "") })
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.Len(t, got["hosts"], 2*topologyPageSize+1)
	assert.Len(t, got["links"], 1)
	assert.Equal(t, uint32(3), rec.request(t, "GetNetworkTopology").(*platformv1.GetNetworkTopologyRequest).GetPagination().GetPage())
}

func TestTopology_OneHost(t *testing.T) {
	rec, flags := startSDNServer(t, cli.OutputFormatTable)
	rec.respond("GetNetworkTopology", twoHostTopology())

	out, err := topologyTable(t, flags, "--host", "1")
	require.NoError(t, err)
	assert.Contains(t, out, "host-1")
	assert.Contains(t, out, "2/br-far/vxlan0", "the far end of the host's link is named")
	assert.NotContains(t, out, "host-2")
	assert.NotContains(t, out, "patch-a", "a link of another host is not shown")

	// The answer names host-1 by its id; its name is not one.
	for _, absent := range []string{"9", "host-1"} {
		out, err = topologyTable(t, flags, "--host", absent)
		var notFound *ErrTopologyHostNotFound
		require.ErrorAs(t, err, &notFound)
		assert.Equal(t, absent, notFound.Host)
		assert.NotContains(t, out, "answering")
	}
}

func TestTopology_Failure(t *testing.T) {
	rec, flags := startSDNServer(t, cli.OutputFormatTable)
	rec.failWith(errBackendDown)
	_, err := topologyTable(t, flags)
	require.ErrorContains(t, err, "failed to get the network topology")

	assertNoContextError(t, runTopology(&cobra.Command{}, noContextFlags(), ""))
}
