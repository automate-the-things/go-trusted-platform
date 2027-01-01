//go:build integration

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
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/cluster"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/topology"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/vxlan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testenv"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const (
	topoBridge  = "br-int"
	topoUplink  = "up0"
	topoSegment = 5001
	// topoUnderlayMTU is the MTU of the platform's switch ports.
	topoUnderlayMTU = 9216
	topoVXLANPort   = 4789

	topoSystemTenant = "system"
	topoTenantA      = "tenant-a"
	topoTenantB      = "tenant-b"

	// topoSchema is where the openvswitch package has its database schema.
	topoSchema = "/usr/share/openvswitch/vswitch.ovsschema"

	topoPoll = 100 * time.Millisecond
	// topoSwitchWithin bounds the start and the stop of a switch, and the
	// wait for it to tell the state of a new port.
	topoSwitchWithin = 15 * time.Second
	// topoRecordWithin bounds the wait for a host's record. A host reads its
	// switch every 5 seconds, so a change is in the second read at the latest.
	topoRecordWithin = 20 * time.Second
	// topoStale is an age at which a record's host no longer answers.
	topoStale = 91 * time.Second
)

// topoWholeRefusal is the daemon's answer to a caller of the system tenant
// whose sdn:read is not verified.
const topoWholeRefusal = "rpc error: code = PermissionDenied desc = " +
	"the topology of every tenant needs sdn:read in the system tenant"

// topoRefusals is how each transport of the devcontainer refuses the whole
// topology: what its adapter's error starts with. Each ends with
// topoWholeRefusal, which is all that gRPC says. The devcontainer issues no
// platform token, so on these the caller is the admin certificate, and no
// sdn:read is verified for it. The other two, Unix and the command, reach the
// daemon's local socket as the host's operator.
var topoRefusals = map[string]string{
	"gRPC": topoWholeRefusal,
	"REST": fmt.Sprintf("REST API error (status %d): ", http.StatusForbidden),
	"QUIC": fmt.Sprintf("QUIC error (0x%02x): ", quicwire.StatusPermissionDenied),
	"MCP":  fmt.Sprintf("MCP error (%d): ", mcpwire.PermissionDenied),
}

// TestSDNTopologyMultiProtocol builds two bridges joined by a patch pair, one
// with an instance's port, on the daemon's switch and reads them over every
// transport and with the command. The host's operator gets the same hosts,
// bridges, ports and links over the local socket and with the command, and a
// caller with sdn:read gets them from the service on the same switch. A caller
// without it is refused in the same words on gRPC, REST, QUIC and MCP.
func TestSDNTopologyMultiProtocol(t *testing.T) {
	requireOVS(t)

	inner, outer := GenerateUniqueBridgeName("topi"), GenerateUniqueBridgeName("topo")
	toOuter, toInner := inner+"-peer", outer+"-peer"
	instance := fmt.Sprintf("tpi%d", time.Now().UnixNano()%1_000_000_000)
	t.Cleanup(func() {
		runCmdQuiet("ovs-vsctl", "--if-exists", "del-br", inner)
		runCmdQuiet("ovs-vsctl", "--if-exists", "del-br", outer)
	})
	runCmd(t, "ovs-vsctl", "add-br", inner)
	runCmd(t, "ovs-vsctl", "add-br", outer)
	runCmd(t, "ovs-vsctl",
		"add-port", inner, toOuter, "--", "set", "Interface", toOuter, "type=patch", "options:peer="+toInner, "--",
		"add-port", outer, toInner, "--", "set", "Interface", toInner, "type=patch", "options:peer="+toOuter)
	addInstancePort(t, "", inner, instance, "vm-1", topoTenantA)

	reader := NewSDNUnixAdapter()
	ctx := setupZoneAdapter(t, reader)
	var want *platformv1.NetworkTopology
	var readErr error
	waitFor(ctx, t, "the patch link between the new bridges is up", topoPoll, topoSwitchWithin, func() bool {
		var topo *platformv1.NetworkTopology
		if topo, readErr = reader.GetNetworkTopology(ctx); readErr != nil {
			t.Logf("GetNetworkTopology: %v", readErr)
			return false
		}
		want = partOfBridges(topo, inner, outer)
		return len(want.Links) == 1 &&
			want.Links[0].State == platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_UP
	})

	require.Len(t, want.Hosts, 1, "both bridges are on the daemon's host")
	host := want.Hosts[0]
	assert.Equal(t, platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_ANSWERING, host.State)
	require.Len(t, host.Bridges, 2)
	at := slices.IndexFunc(host.Bridges, func(b *platformv1.TopologyBridge) bool { return b.Name == inner })
	require.GreaterOrEqual(t, at, 0)
	bridge := host.Bridges[at]
	require.NotNil(t, bridge.PortCount, "a caller of the whole network gets the counts")
	assert.EqualValues(t, len(bridge.Ports), bridge.GetPortCount())
	at = slices.IndexFunc(bridge.Ports, func(p *platformv1.TopologyPort) bool { return p.Name == instance })
	require.GreaterOrEqual(t, at, 0, "the instance's port is on its bridge")
	port := bridge.Ports[at]
	assert.Equal(t, "internal", port.Type)
	assert.Equal(t, "vm-1", port.InstanceId)
	assert.Equal(t, "vm", port.InstanceKind)
	assert.Equal(t, topoTenantA, port.TenantId)

	link := want.Links[0]
	assert.Equal(t, platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_PATCH, link.Kind)
	assert.ElementsMatch(t,
		[]string{host.Id + "/" + inner + "/" + toOuter, host.Id + "/" + outer + "/" + toInner},
		[]string{endName(link.A), endName(link.B)})

	for _, adapter := range NewSDNTestAdaptersWithCLI() {
		t.Run(adapter.Name(), func(t *testing.T) {
			ctx := setupZoneAdapter(t, adapter)
			topo, err := adapter.GetNetworkTopology(ctx)
			if refusal, refused := topoRefusals[adapter.Name()]; refused {
				require.Error(t, err)
				assert.Nil(t, topo)
				assert.True(t, strings.HasPrefix(err.Error(), refusal), "%q starts with %q", err, refusal)
				assert.True(t, strings.HasSuffix(err.Error(), topoWholeRefusal), "%q ends with %q", err, topoWholeRefusal)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, topo)
			got := partOfBridges(topo, inner, outer)
			assert.True(t, proto.Equal(want, got), "want %s\ngot  %s", protojson.Format(want), protojson.Format(got))
		})
	}

	t.Run("CallerWithScope", func(t *testing.T) {
		client, err := ovs.NewClient(ovsdbSocketPath)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, client.Close()) })
		require.NoError(t, client.Connect(ctx))
		svc, err := daemon.NewSDNService(ovsdbSocketPath, daemon.WithOVSClient(client),
			daemon.WithSDNSystemTenant(topoSystemTenant))
		require.NoError(t, err)
		resp, err := svc.GetNetworkTopology(
			grpcapi.ContextWithAuthorizedContext(ctx, &platformtoken.AuthorizedContext{
				Subject: "reader", TenantID: topoSystemTenant, Scopes: []string{"sdn:read"}}),
			&platformv1.GetNetworkTopologyRequest{})
		require.NoError(t, err)

		got := partOfBridges(resp.GetTopology(), inner, outer)
		require.Len(t, got.Hosts, 1)
		// This service is in no cluster and names the host by its hostname;
		// the daemon may name it by its node id.
		own := got.Hosts[0].Id
		got.Hosts[0].Id, got.Hosts[0].Name = host.Id, host.Name
		for _, l := range got.Links {
			for _, end := range []*platformv1.TopologyLinkEnd{l.A, l.B} {
				require.Equal(t, own, end.GetHostId())
				end.HostId = host.Id
			}
		}
		assert.True(t, proto.Equal(want, got), "want %s\ngot  %s", protojson.Format(want), protojson.Format(got))
	})
}

// partOfBridges is what topo has of the named bridges, without the time each
// host was read, which no two calls share.
func partOfBridges(topo *platformv1.NetworkTopology, names ...string) *platformv1.NetworkTopology {
	part := &platformv1.NetworkTopology{}
	for _, h := range topo.GetHosts() {
		host := &platformv1.TopologyHost{Id: h.Id, Name: h.Name, State: h.State}
		for _, b := range h.Bridges {
			if slices.Contains(names, b.Name) {
				host.Bridges = append(host.Bridges, b)
			}
		}
		if len(host.Bridges) > 0 {
			part.Hosts = append(part.Hosts, host)
		}
	}
	for _, l := range topo.GetLinks() {
		if slices.Contains(names, l.GetA().GetBridge()) || slices.Contains(names, l.GetB().GetBridge()) {
			part.Links = append(part.Links, l)
		}
	}
	return part
}

func endName(e *platformv1.TopologyLinkEnd) string {
	return e.GetHostId() + "/" + e.GetBridge() + "/" + e.GetPort()
}

// TestSDNTopology_TwoHosts runs two hosts, each a network namespace with a
// switch of its own, joined by the overlay. Asked on either, the network has
// both hosts, their bridges, and the one link with both of its ends.
func TestSDNTopology_TwoHosts(t *testing.T) {
	lab := newTopologyLab(t)

	for _, asked := range lab.hosts {
		topo := lab.waitUp(t, asked)

		require.Len(t, topo.Hosts, 2)
		for _, h := range lab.hosts {
			got := hostOf(t, topo, h.self.ID)
			assert.Equal(t, h.self.Name, got.Name)
			assert.Equal(t, topology.HostAnswering, got.State)
			require.Len(t, got.Bridges, 1)
			assert.Equal(t, topoBridge, got.Bridges[0].Name)
			assert.NotNil(t, got.Bridges[0].Counts)
			assert.True(t, slices.ContainsFunc(got.Bridges[0].Ports, func(p topology.Port) bool {
				return p.Name == h.vtep.PortName() && p.Type == "vxlan"
			}), "the bridge of %s has the overlay's port", h.self.ID)
		}

		require.Len(t, topo.Links, 1, "the two ends are one link")
		link := topo.Links[0]
		assert.Equal(t, topology.LinkOverlay, link.Kind)
		assert.EqualValues(t, topoSegment, link.Segment)
		assert.ElementsMatch(t, []topology.End{lab.hosts[0].end(), lab.hosts[1].end()}, link.Ends[:])
	}
}

// TestSDNTopology_StoppedHost stops one of two hosts. When its record is older
// than 90 seconds the host is listed as not answering, with the bridges and
// the link it last had. The test asks with a later clock and does not wait.
func TestSDNTopology_StoppedHost(t *testing.T) {
	lab := newTopologyLab(t)
	asked, stopped := lab.hosts[0], lab.hosts[1]
	before := hostOf(t, lab.waitUp(t, asked), stopped.self.ID)

	stopped.stop()
	_, err := stopped.collect(lab.ctx)
	require.Error(t, err, "the switch of a stopped host is not read")

	records, err := lab.records.ListByHost(lab.ctx, []string{stopped.self.ID})
	require.NoError(t, err)
	require.Len(t, records, 1, "the record outlives its host")
	last := records[0].ReadAt

	topo, err := lab.ask(asked, last.Add(topoStale))
	require.NoError(t, err)
	require.Len(t, topo.Hosts, 2)
	assert.Equal(t, topology.HostAnswering, hostOf(t, topo, asked.self.ID).State)

	got := hostOf(t, topo, stopped.self.ID)
	assert.Equal(t, topology.HostNotAnswering, got.State)
	assert.Equal(t, stopped.self.Name, got.Name)
	assert.True(t, got.ReadAt.Equal(last), "it says when the host was last read")
	require.Len(t, got.Bridges, 1)
	assert.Equal(t, before.Bridges[0].ID, got.Bridges[0].ID)
	assert.Equal(t, before.Bridges[0].Ports, got.Bridges[0].Ports)

	require.Len(t, topo.Links, 1)
	assert.ElementsMatch(t, []topology.End{asked.end(), stopped.end()}, topo.Links[0].Ends[:],
		"the link keeps the end of the stopped host")
}

// TestSDNTopology_TenantSeesItsOwn gives two tenants ports on the same
// bridge. A tenant gets its own ports and nothing of the other, on one host
// from the daemon's call and over two hosts from the filter the call uses.
func TestSDNTopology_TenantSeesItsOwn(t *testing.T) {
	lab := newTopologyLab(t)
	first, second := lab.hosts[0], lab.hosts[1]
	addInstancePort(t, first.db, topoBridge, "vm-a", "vm-a-id", topoTenantA)
	addInstancePort(t, first.db, topoBridge, "vm-b", "vm-b-id", topoTenantB)
	addInstancePort(t, second.db, topoBridge, "vm-b", "vm-b-far", topoTenantB)

	t.Run("OneHost", func(t *testing.T) {
		svc, err := daemon.NewSDNService(first.db, daemon.WithOVSClient(first.client),
			daemon.WithSDNSystemTenant(topoSystemTenant))
		require.NoError(t, err)
		read := func(tenantID string) *platformv1.NetworkTopology {
			ctx := grpcapi.ContextWithAuthorizedContext(lab.ctx, &platformtoken.AuthorizedContext{
				Subject: "reader", TenantID: tenantID, Scopes: []string{"sdn:read"}})
			resp, err := svc.GetNetworkTopology(ctx, &platformv1.GetNetworkTopologyRequest{})
			require.NoError(t, err)
			return resp.GetTopology()
		}

		whole := read(topoSystemTenant)
		require.Len(t, whole.Hosts, 1)
		require.Len(t, whole.Hosts[0].Bridges, 1)
		names := portNames(whole.Hosts[0].Bridges[0])
		assert.Contains(t, names, "vm-a")
		assert.Contains(t, names, "vm-b")

		own := read(topoTenantA)
		require.Len(t, own.Hosts, 1)
		assert.Empty(t, own.Hosts[0].Name)
		require.Len(t, own.Hosts[0].Bridges, 1)
		bridge := own.Hosts[0].Bridges[0]
		assert.Equal(t, []string{"vm-a"}, portNames(bridge))
		assert.Nil(t, bridge.PortCount, "a count would tell of the other tenant's ports")
		assert.Nil(t, bridge.FlowCount)
		assert.Empty(t, own.Links)

		assert.Empty(t, read("tenant-without-ports").Hosts)
	})

	t.Run("TwoHosts", func(t *testing.T) {
		var whole topology.Topology
		waitFor(lab.ctx, t, "the record of the second host has the new port", topoPoll, topoRecordWithin, func() bool {
			var err error
			if whole, err = lab.ask(first, time.Now()); err != nil {
				t.Logf("read the topology: %v", err)
				return false
			}
			far := slices.IndexFunc(whole.Hosts, func(h topology.Host) bool { return h.ID == second.self.ID })
			return far >= 0 && slices.ContainsFunc(whole.Hosts[far].Bridges, func(b topology.Bridge) bool {
				return slices.ContainsFunc(b.Ports, func(p topology.Port) bool { return p.TenantID == topoTenantB })
			})
		})

		ownA := topology.Filter(whole, topoSystemTenant, topoTenantA)
		require.Len(t, ownA.Hosts, 1, "the second host has no port of the tenant")
		assert.Equal(t, first.self.ID, ownA.Hosts[0].ID)

		ownB := topology.Filter(whole, topoSystemTenant, topoTenantB)
		require.Len(t, ownB.Hosts, 2)
		for _, view := range []struct {
			tenant string
			topo   topology.Topology
		}{{topoTenantA, ownA}, {topoTenantB, ownB}} {
			assert.Empty(t, view.topo.Links, "the overlay's tunnel is no tenant's")
			for _, h := range view.topo.Hosts {
				assert.Empty(t, h.Name)
				for _, b := range h.Bridges {
					assert.Nil(t, b.Counts)
					for _, p := range b.Ports {
						assert.Equal(t, view.tenant, p.TenantID, "port %s", p.Name)
					}
				}
			}
		}
	})
}

func portNames(b *platformv1.TopologyBridge) []string {
	names := make([]string, 0, len(b.Ports))
	for _, p := range b.Ports {
		names = append(names, p.Name)
	}
	return names
}

func hostOf(t *testing.T, topo topology.Topology, id string) topology.Host {
	t.Helper()
	at := slices.IndexFunc(topo.Hosts, func(h topology.Host) bool { return h.ID == id })
	require.GreaterOrEqual(t, at, 0, "host %s is listed", id)
	return topo.Hosts[at]
}

// addInstancePort adds a port with an instance behind it to bridge, on the
// switch whose database socket is db, or on the machine's own when db is "".
func addInstancePort(t *testing.T, db, bridge, port, instance, tenantID string) {
	t.Helper()
	args := []string{"add-port", bridge, port,
		"--", "set", "Interface", port, "type=internal",
		"--", "set", "Port", port,
		"external_ids:" + topology.ExternalIDInstance + "=" + instance,
		"external_ids:" + topology.ExternalIDInstanceKind + "=vm",
		"external_ids:" + topology.ExternalIDTenant + "=" + tenantID}
	if db != "" {
		args = append([]string{"--db=unix:" + db}, args...)
	}
	runCmd(t, "ovs-vsctl", args...)
}

// topologyLab is two hosts of one cluster. Each keeps its record in the store
// they share.
type topologyLab struct {
	ctx     context.Context
	records *cluster.TopologyDAO
	hosts   [2]*topologyLabHost
}

// topologyLabHost is a network namespace with its own Open vSwitch, whose
// bridge carries the overlay's port.
type topologyLabHost struct {
	self    topology.Identity
	ns      string
	address netip.Addr
	far     netip.Addr
	db      string
	client  *ovs.Client
	vtep    *vxlan.VTEPManager
	// stop ends the host's publisher and its switch.
	stop func()
}

func newTopologyLab(t *testing.T) *topologyLab {
	t.Helper()
	requireRoot(t)
	for _, command := range []string{"ip", "ovs-vsctl", "ovsdb-tool", "ovsdb-server", "ovs-vswitchd"} {
		requireCommand(t, command)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)

	store := quicbaas.NewMockStorage()
	require.NoError(t, store.Start(ctx))
	t.Cleanup(func() { assert.NoError(t, store.Stop(context.Background())) })
	lab := &topologyLab{
		ctx:     ctx,
		records: cluster.NewTopologyDAO(store, logging.DefaultLogger()),
	}
	addresses := [2]netip.Addr{netip.MustParseAddr("198.18.41.1"), netip.MustParseAddr("198.18.41.2")}
	for i := range lab.hosts {
		h := &topologyLabHost{
			self:    topology.Identity{ID: fmt.Sprint(i + 1), Name: fmt.Sprintf("host-%d", i+1)},
			ns:      fmt.Sprintf("topo-%d-%d", os.Getpid(), i+1),
			address: addresses[i],
			far:     addresses[1-i],
		}
		runCmdQuiet("ip", "netns", "del", h.ns)
		t.Cleanup(func() { runCmdQuiet("ip", "netns", "del", h.ns) })
		runCmd(t, "ip", "netns", "add", h.ns)
		lab.hosts[i] = h
	}
	runCmd(t, "ip", testenv.VethNetnsArgs(topoUplink, lab.hosts[0].ns, topoUplink, lab.hosts[1].ns)...)
	for _, h := range lab.hosts {
		runCmd(t, "ip", "-n", h.ns, "addr", "add", h.address.String()+"/24", "dev", topoUplink)
		runCmd(t, "ip", "-n", h.ns, "link", "set", topoUplink, "mtu", fmt.Sprint(topoUnderlayMTU), "up")
		h.start(ctx, t, lab.records)
	}
	return lab
}

// start runs the host's switch, puts the overlay's port on its bridge and
// publishes the host's record.
func (h *topologyLabHost) start(ctx context.Context, t *testing.T, records *cluster.TopologyDAO) {
	t.Helper()
	// t.TempDir is too long a path for a socket.
	dir, err := os.MkdirTemp("", "topo")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	h.db = filepath.Join(dir, "db.sock")
	database := filepath.Join(dir, "conf.db")
	runCmd(t, "ovsdb-tool", "create", database, topoSchema)

	stopServer := h.run(t, dir, "ovsdb-server", "--remote=punix:"+h.db, "--pidfile", database)
	waitFor(ctx, t, "the switch database of "+h.self.Name, topoPoll, topoSwitchWithin, func() bool {
		_, err := os.Stat(h.db)
		return err == nil
	})
	runCmd(t, "ovs-vsctl", "--db=unix:"+h.db, "--retry", "--no-wait", "init")
	stopSwitch := h.run(t, dir, "ovs-vswitchd", "unix:"+h.db, "--pidfile")
	// Without --no-wait the command returns when ovs-vswitchd has the bridge.
	runCmd(t, "ovs-vsctl", "--db=unix:"+h.db, "add-br", topoBridge)

	h.client, err = ovs.NewClient(h.db, ovs.WithOpenFlowSocketDir(dir), ovs.WithAppCtlRunDir(dir),
		ovs.WithTimeout(topoSwitchWithin))
	require.NoError(t, err)
	require.NoError(t, h.client.Connect(ctx))

	h.vtep, err = vxlan.NewVTEPManager(vxlan.VTEPConfig{
		LocalIP: h.address, UnderlayIface: topoUplink, UnderlayMTU: topoUnderlayMTU, VXLANPort: topoVXLANPort,
	}, h.client, topoBridge, slog.New(slog.NewTextHandler(t.Output(), nil)))
	require.NoError(t, err)
	require.NoError(t, h.vtep.Start(ctx))

	publishing, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		topology.NewPublisher(func(ctx context.Context) (topology.Host, bool, error) {
			host, err := h.collect(ctx)
			return host, true, err
		}, records, logging.DefaultLogger()).Run(publishing)
	}()
	stopped := false
	h.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		<-done
		if err := h.client.Close(); err != nil {
			t.Logf("close the switch client of %s: %v", h.self.Name, err)
		}
		stopSwitch()
		stopServer()
	}
	t.Cleanup(h.stop)
}

// run starts a daemon of the switch in the host's namespace, with its sockets
// in dir. The returned function ends it, and does nothing the second time.
func (h *topologyLabHost) run(t *testing.T, dir, name string, args ...string) (stop func()) {
	t.Helper()
	// ip replaces itself with the daemon, so the signal reaches it.
	cmd := exec.Command("ip", append([]string{"netns", "exec", h.ns, name}, args...)...)
	cmd.Env = append(os.Environ(), "OVS_RUNDIR="+dir, "OVS_LOGDIR="+dir, "OVS_DBDIR="+dir)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	require.NoError(t, cmd.Start())
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()

	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Logf("stop %s of %s: %v", name, h.self.Name, err)
		}
		select {
		case <-ended:
		case <-time.After(topoSwitchWithin):
			t.Errorf("%s of %s did not stop on SIGTERM", name, h.self.Name)
			if err := cmd.Process.Kill(); err != nil {
				t.Logf("kill %s of %s: %v", name, h.self.Name, err)
			}
			<-ended
		}
		if t.Failed() {
			t.Logf("%s of %s:\n%s", name, h.self.Name, output.String())
		}
	}
	t.Cleanup(stop)
	return stop
}

// collect reads the host's part of the network. Its end of the overlay's
// tunnel says no state, so the tunnel has the state of the port that carries
// it.
func (h *topologyLabHost) collect(ctx context.Context) (topology.Host, error) {
	overlay := []topology.Tunnel{{Local: h.address, Remote: h.far, Segment: topoSegment}}
	return topology.Collect(ctx, h.client, h.self, overlay, time.Now())
}

// end is the host's end of the overlay's link.
func (h *topologyLabHost) end() topology.End {
	return topology.End{HostID: h.self.ID, Bridge: topoBridge, Port: h.vtep.PortName(), Address: h.address}
}

// ask reads the network as the daemon of the asked host does at the time now:
// its own switch, and the record of each other member.
func (l *topologyLab) ask(asked *topologyLabHost, now time.Time) (topology.Topology, error) {
	self, err := asked.collect(l.ctx)
	if err != nil {
		return topology.Topology{}, err
	}
	var members []topology.Identity
	var others []string
	for _, h := range l.hosts {
		// The cluster knows its members by their ids alone.
		members = append(members, topology.Identity{ID: h.self.ID})
		if h != asked {
			others = append(others, h.self.ID)
		}
	}
	records, err := l.records.ListByHost(l.ctx, others)
	if err != nil {
		return topology.Topology{}, err
	}
	return topology.Build(topology.Members(self, members, records, now)), nil
}

// waitUp asks until the link between the hosts is up, which takes the record
// of the other host and the state of both ports.
func (l *topologyLab) waitUp(t *testing.T, asked *topologyLabHost) topology.Topology {
	t.Helper()
	var topo topology.Topology
	waitFor(l.ctx, t, "the overlay link is up, asked on "+asked.self.Name, topoPoll, topoRecordWithin, func() bool {
		var err error
		if topo, err = l.ask(asked, time.Now()); err != nil {
			t.Logf("read the topology: %v", err)
			return false
		}
		return len(topo.Links) == 1 && topo.Links[0].State == topology.StateUp
	})
	return topo
}
