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

package ipc_test

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/process"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
)

// sectionNode is a child gateway that holds the document it was given, a
// fresh one per start: like a relaunched child it begins with nothing.
type sectionNode struct {
	// onApply, when set, runs inside every Apply and can refuse it.
	onApply func() error
	holds   *gwstate.DesiredConfig
}

func (n *sectionNode) GetState() gateway.GatewayState          { return gateway.GatewayStateRunning }
func (n *sectionNode) ServiceReports() []gateway.ServiceReport { return nil }
func (n *sectionNode) Snapshot() *gwstate.Snapshot             { return &gwstate.Snapshot{} }
func (n *sectionNode) DesiredConfigState() gwstate.DesiredConfigState {
	return gwstate.DesiredConfigState{}
}

func (n *sectionNode) Apply(_ context.Context, desired *gwstate.DesiredConfig) error {
	if n.onApply != nil {
		if err := n.onApply(); err != nil {
			return err
		}
	}
	n.holds = desired
	return nil
}

// applied is the sections the node applied, as gateway.AppliedDesired gives
// them.
func (n *sectionNode) applied() *gwstate.DesiredConfig {
	if n.holds == nil {
		return nil
	}
	return &gwstate.DesiredConfig{GatewayID: n.holds.GatewayID, LoadBalancer: n.holds.LoadBalancer, NAT: n.holds.NAT}
}

// startService serves node as the named process of the class table does,
// keeping its state under dataDir, and returns its server and a client.
func startService(t *testing.T, name, dataDir string, node *sectionNode) (*ipc.Server, *ipc.Client) {
	t.Helper()
	def, err := process.DefinitionByName(name)
	require.NoError(t, err)
	dir, err := os.MkdirTemp("/tmp", "gwds")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })

	uid := uint32(os.Getuid())
	server := ipc.NewServer(node, ipc.Policy{ControlUIDs: []uint32{uid}, DatapathUIDs: []uint32{uid}})
	server.KeepDesired(def.DesiredPath(dataDir), node.applied, slog.New(slog.DiscardHandler))
	socket := filepath.Join(dir, "p.sock")
	require.NoError(t, server.Listen(socket, 0o600, -1))
	served := make(chan error, 1)
	go func() { served <- server.Serve() }()
	t.Cleanup(func() {
		server.Stop()
		assert.NoError(t, <-served)
	})
	client, err := ipc.Dial(socket)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	return server, client
}

func desiredContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// newStateDir is a data directory in which the supervisor created the state
// directory of the named process, and the path of its desired.json.
func newStateDir(t *testing.T, name string) (dataDir, file string) {
	t.Helper()
	def, err := process.DefinitionByName(name)
	require.NoError(t, err)
	dataDir = t.TempDir()
	stateDir := filepath.Join(dataDir, def.StateDir)
	require.NoError(t, os.Mkdir(stateDir, 0o700))
	return dataDir, filepath.Join(stateDir, "desired.json")
}

// desiredDocument is a control-plane document with every section; its DNAT
// forwards to internal.
func desiredDocument(internal string) *gwstate.DesiredConfig {
	return &gwstate.DesiredConfig{
		GatewayID: "gw-test",
		Version:   "rev-" + internal,
		LoadBalancer: &gwstate.DesiredLoadBalancer{VIPs: []gwstate.DesiredVIP{{
			Address: "198.51.100.20", Port: 80, Protocol: "tcp",
			Backends: []gwstate.DesiredBackend{{Address: "198.51.100.107", Port: 8080}},
		}}},
		NAT: &gwstate.DesiredNAT{
			SNATInternalCIDR: "192.0.2.0/24",
			DNAT:             []gwstate.DesiredDNAT{{Protocol: "tcp", External: "203.0.113.10:2222", Internal: internal}},
		},
		VPN: &gwstate.DesiredVPN{Peers: []gwstate.DesiredVPNPeer{{TenantID: "tenant-a", DeviceID: "laptop-1"}}},
	}
}

func startErrorOf(t *testing.T, client *ipc.Client) string {
	t.Helper()
	status, err := client.Status(desiredContext(t))
	require.NoError(t, err)
	return status.GetStartError()
}

// restored starts a fresh datapath over dataDir and returns what it holds
// before any document reaches it.
func restored(t *testing.T, dataDir string) *gwstate.DesiredConfig {
	t.Helper()
	node := &sectionNode{}
	server, _ := startService(t, "datapath", dataDir, node)
	require.NoError(t, server.RestoreDesired(desiredContext(t)))
	return node.holds
}

func TestService_ReappliesLastDesiredAtStart(t *testing.T) {
	dataDir, file := newStateDir(t, "datapath")
	assert.Nil(t, restored(t, dataDir), "a first start has nothing to apply")

	node := &sectionNode{}
	node.onApply = func() error {
		_, err := os.Stat(file)
		assert.ErrorIs(t, err, fs.ErrNotExist, "nothing is kept before it is applied")
		return nil
	}
	server, client := startService(t, "datapath", dataDir, node)
	first := desiredDocument("192.0.2.5:22")
	_, err := client.ApplyDesired(desiredContext(t), first)
	require.NoError(t, err)

	info, err := os.Stat(file)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
	held := restored(t, dataDir)
	require.NotNil(t, held)
	assert.Equal(t, first.LoadBalancer, held.LoadBalancer)
	assert.Equal(t, first.NAT, held.NAT)
	assert.Nil(t, held.VPN, "the vpn section is not the datapath's to keep")
	assert.NotEqual(t, first.EffectiveVersion(), held.EffectiveVersion(),
		"the document holds more than the kept sections, so it must not be taken as applied")

	// A document that was not applied is not kept.
	node.onApply = func() error { return errors.New("nat: applier lost netlink") }
	second := desiredDocument("192.0.2.6:22")
	_, err = client.ApplyDesired(desiredContext(t), second)
	require.Error(t, err)
	assert.Equal(t, first.NAT, restored(t, dataDir).NAT)

	// One that was replaces the file, and a restore after it changes nothing.
	node.onApply = nil
	_, err = client.ApplyDesired(desiredContext(t), second)
	require.NoError(t, err)
	assert.Equal(t, second.NAT, restored(t, dataDir).NAT)
	require.NoError(t, os.WriteFile(file, []byte("{"), 0o600))
	require.NoError(t, server.RestoreDesired(desiredContext(t)))
	assert.Equal(t, second.NAT, node.holds.NAT)

	// One without a section leaves nothing to apply.
	_, err = client.ApplyDesired(desiredContext(t), &gwstate.DesiredConfig{GatewayID: "gw-test", Version: "rev-none"})
	require.NoError(t, err)
	assert.Nil(t, restored(t, dataDir))

	entries, err := os.ReadDir(filepath.Dir(file))
	require.NoError(t, err)
	assert.Empty(t, entries, "no temporary file stays behind")
}

func TestService_UnreadableDesiredFileIsReported(t *testing.T) {
	for name, content := range map[string]string{
		"empty":           "",
		"truncated":       `{"gateway_id":"gw-test","nat":{"dnat":[`,
		"null":            "null",
		"empty object":    "{}",
		"no section":      `{"gateway_id":"gw-test"}`,
		"unknown section": `{"gateway_id":"gw-test","nat":{},"routes":{}}`,
		"invalid address": `{"gateway_id":"gw-test","nat":{"snat_internal_cidr":"192.0.2"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			dataDir, file := newStateDir(t, "datapath")
			require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
			node := &sectionNode{}
			server, client := startService(t, "datapath", dataDir, node)

			err := server.RestoreDesired(desiredContext(t))
			var kept *ipc.ErrDesiredFile
			require.ErrorAs(t, err, &kept)
			assert.Equal(t, file, kept.Path)
			assert.Equal(t, "parse", kept.Op)
			assert.Nil(t, node.holds, "a damaged file is not an empty configuration")
			assert.Equal(t, err.Error(), startErrorOf(t, client))
			left, readErr := os.ReadFile(file)
			require.NoError(t, readErr)
			assert.Equal(t, content, string(left), "the damaged file stays for the operator")

			desired := desiredDocument("192.0.2.5:22")
			_, err = client.ApplyDesired(desiredContext(t), desired)
			require.NoError(t, err)
			assert.Empty(t, startErrorOf(t, client), "the control plane's document replaces the file")
			assert.Equal(t, desired.NAT, restored(t, dataDir).NAT)
		})
	}

	t.Run("not a file", func(t *testing.T) {
		dataDir, file := newStateDir(t, "datapath")
		require.NoError(t, os.Mkdir(file, 0o700))
		node := &sectionNode{}
		server, client := startService(t, "datapath", dataDir, node)
		err := server.RestoreDesired(desiredContext(t))
		var kept *ipc.ErrDesiredFile
		require.ErrorAs(t, err, &kept)
		assert.Equal(t, "read", kept.Op)
		assert.Nil(t, node.holds)
		assert.Contains(t, startErrorOf(t, client), file)
	})

	t.Run("not applied", func(t *testing.T) {
		dataDir, file := newStateDir(t, "datapath")
		require.NoError(t, os.WriteFile(file, []byte(`{"gateway_id":"gw-test","nat":{}}`), 0o600))
		refused := errors.New("nat: applier lost netlink")
		server, client := startService(t, "datapath", dataDir, &sectionNode{onApply: func() error { return refused }})
		require.ErrorIs(t, server.RestoreDesired(desiredContext(t)), refused)
		assert.Contains(t, startErrorOf(t, client), refused.Error())
	})

	t.Run("not written", func(t *testing.T) {
		dataDir, file := newStateDir(t, "datapath")
		require.NoError(t, os.Remove(filepath.Dir(file)))
		_, client := startService(t, "datapath", dataDir, &sectionNode{})
		desired := desiredDocument("192.0.2.5:22")
		_, err := client.ApplyDesired(desiredContext(t), desired)
		require.NoError(t, err, "the document is applied, whether it could be kept or not")
		assert.Contains(t, startErrorOf(t, client), file)

		require.NoError(t, os.Mkdir(filepath.Dir(file), 0o700))
		_, err = client.ApplyDesired(desiredContext(t), desired)
		require.NoError(t, err)
		assert.Empty(t, startErrorOf(t, client), "the same document again writes the file")
		assert.Equal(t, desired.NAT, restored(t, dataDir).NAT)
	})
}

func TestService_VPNKeepsNoPeersOnDisk(t *testing.T) {
	dataDir, _ := newStateDir(t, "vpn")
	node := &sectionNode{}
	_, client := startService(t, "vpn", dataDir, node)
	_, err := client.ApplyDesired(desiredContext(t), desiredDocument("192.0.2.5:22"))
	require.NoError(t, err)
	require.NotNil(t, node.holds)
	require.Len(t, node.holds.VPN.Peers, 1, "the vpn process was given a peer")

	require.NoError(t, filepath.WalkDir(dataDir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			t.Errorf("the vpn process left %s", path)
		}
		return err
	}))
	next := &sectionNode{}
	server, _ := startService(t, "vpn", dataDir, next)
	require.NoError(t, server.RestoreDesired(desiredContext(t)))
	assert.Nil(t, next.holds, "a restarted vpn process admits nobody before the control plane says so")

	// The datapath is sent the whole document, and keeps no peer either.
	datapathDir, file := newStateDir(t, "datapath")
	_, client = startService(t, "datapath", datapathDir, &sectionNode{})
	_, err = client.ApplyDesired(desiredContext(t), desiredDocument("192.0.2.5:22"))
	require.NoError(t, err)
	kept, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.NotContains(t, string(kept), "laptop-1")
}
