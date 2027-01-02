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

package qemu

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netlink"
)

// fakeOVSDB is an Open vSwitch database with one bridge, "br0". It keeps the
// names of the ports put on the bridge.
type fakeOVSDB struct {
	socket string

	mu    sync.Mutex
	ports map[string]bool
}

type fakeOVSDBOp struct {
	Op    string         `json:"op"`
	Table string         `json:"table"`
	Row   map[string]any `json:"row"`
	Where [][]any        `json:"where"`
}

func newFakeOVSDB(t *testing.T) *fakeOVSDB {
	t.Helper()
	db := &fakeOVSDB{socket: filepath.Join(t.TempDir(), "db.sock"), ports: map[string]bool{}}
	l, err := net.Listen("unix", db.socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go db.serve(conn)
		}
	}()
	return db
}

func (db *fakeOVSDB) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	in, out := json.NewDecoder(conn), json.NewEncoder(conn)
	for {
		var req struct {
			ID     uint64            `json:"id"`
			Params []json.RawMessage `json:"params"`
		}
		if in.Decode(&req) != nil || len(req.Params) == 0 {
			return
		}
		results := make([]map[string]any, 0, len(req.Params))
		for _, raw := range req.Params[1:] { // the first is the database name
			var op fakeOVSDBOp
			if json.Unmarshal(raw, &op) != nil {
				return
			}
			results = append(results, db.apply(op))
		}
		if out.Encode(map[string]any{"id": req.ID, "result": results}) != nil {
			return
		}
	}
}

func (db *fakeOVSDB) apply(op fakeOVSDBOp) map[string]any {
	db.mu.Lock()
	defer db.mu.Unlock()
	var key string // a port's uuid is its name
	if len(op.Where) == 1 && len(op.Where[0]) == 3 {
		switch v := op.Where[0][2].(type) {
		case string:
			key = v
		case []any:
			key, _ = v[1].(string)
		}
	}
	switch {
	case op.Op == "insert":
		name, _ := op.Row["name"].(string)
		if op.Table == "Port" {
			db.ports[name] = true
		}
		return map[string]any{"uuid": []any{"uuid", name}}
	case op.Op == "select" && (op.Table == "Bridge" && key == "br0" || op.Table == "Port" && db.ports[key]):
		return map[string]any{"rows": []any{map[string]any{"_uuid": []any{"uuid", key}, "name": key}}}
	case op.Op == "select":
		return map[string]any{"rows": []any{}}
	case op.Op == "delete" && op.Table == "Port":
		delete(db.ports, key)
	}
	return map[string]any{"count": 1}
}

func (db *fakeOVSDB) has(name string) bool {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.ports[name]
}

// tapHost is a netlink seam that keeps TAP devices in memory. up has every
// device that was ever raised.
type tapHost struct {
	netlinkOps964
	links map[string]bool
	up    []string
}

func newTAPHost(t *testing.T) *tapHost {
	t.Helper()
	h := &tapHost{links: map[string]bool{}}
	netlink.SetNetlinkOps(h)
	t.Cleanup(netlink.ResetNetlinkOps)
	return h
}

func (h *tapHost) LinkByName(name string) (vnl.Link, error) {
	if !h.links[name] {
		return nil, errors.New("Link not found")
	}
	return &vnl.Tuntap{LinkAttrs: vnl.LinkAttrs{Name: name}, Mode: vnl.TUNTAP_MODE_TAP}, nil
}

func (h *tapHost) LinkAdd(l vnl.Link) error {
	h.links[l.Attrs().Name] = true
	return nil
}

func (h *tapHost) LinkSetMTU(vnl.Link, int) error { return nil }

func (h *tapHost) LinkSetUp(l vnl.Link) error {
	h.up = append(h.up, l.Attrs().Name)
	return nil
}

func ovsNetworkOn(t *testing.T, db *fakeOVSDB, ovs OVSConfig) *OVSNetwork {
	t.Helper()
	ovs.Enable, ovs.BridgeName, ovs.SocketPath = true, "br0", db.socket
	n, err := NewOVSNetwork(&Config{OVS: &ovs}, logging.DefaultLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = n.Close() })
	return n
}

// A TAP that is held down is on the bridge without ever having been up, so no
// frame passes between its creation and the verdict that opens it.
func TestOVSNetwork_SetupLeavesAHeldTAPDown(t *testing.T) {
	for _, hold := range []bool{true, false} {
		host, db := newTAPHost(t), newFakeOVSDB(t)
		n := ovsNetworkOn(t, db, OVSConfig{PortName: "tap-a", HoldDown: hold})
		require.NoError(t, n.Setup(context.Background()))
		assert.Equal(t, "tap-a", n.GetTAPName())
		assert.True(t, db.has("tap-a"))
		if hold {
			assert.Empty(t, host.up)
		} else {
			assert.Equal(t, []string{"tap-a"}, host.up)
		}
	}
}

// stuckTAPHost refuses to delete a link while stuck is set.
type stuckTAPHost struct {
	*tapHost
	stuck error
}

func (h *stuckTAPHost) LinkDel(l vnl.Link) error {
	if h.stuck != nil {
		return h.stuck
	}
	delete(h.links, l.Attrs().Name)
	return nil
}

// Remove can be repeated after an error: the port that the first call took off
// the bridge is no error of the second one, which deletes the TAP device.
func TestOVSNetwork_RemoveFinishesWhatIsLeft(t *testing.T) {
	host, db := &stuckTAPHost{tapHost: newTAPHost(t), stuck: errors.New("device busy")}, newFakeOVSDB(t)
	netlink.SetNetlinkOps(host)
	n := ovsNetworkOn(t, db, OVSConfig{PortName: "tap-a", HoldDown: true})
	ctx := context.Background()
	require.NoError(t, n.Setup(ctx))

	require.ErrorIs(t, n.Remove(ctx), host.stuck)
	assert.False(t, db.has("tap-a"))
	assert.Equal(t, "tap-a", n.GetTAPName())

	host.stuck = nil
	require.NoError(t, n.Remove(ctx))
	assert.False(t, host.links["tap-a"])
	assert.Empty(t, n.GetTAPName())
	require.NoError(t, n.Remove(ctx))
}

// A Cleanup that failed can be repeated, and accepts what is already gone.
func TestOVSNetwork_CleanupFinishesWhatIsLeft(t *testing.T) {
	host, db := &stuckTAPHost{tapHost: newTAPHost(t), stuck: errors.New("device busy")}, newFakeOVSDB(t)
	netlink.SetNetlinkOps(host)
	n := ovsNetworkOn(t, db, OVSConfig{PortName: "tap-a"})
	ctx := context.Background()
	require.NoError(t, n.Setup(ctx))

	require.ErrorIs(t, n.Cleanup(ctx), host.stuck)
	assert.False(t, db.has("tap-a"))
	assert.Equal(t, "tap-a", n.GetTAPName())

	host.stuck = nil
	require.NoError(t, n.Cleanup(ctx), "the port is already gone")
	assert.False(t, host.links["tap-a"])
	assert.Empty(t, n.GetTAPName())
	require.NoError(t, n.Cleanup(ctx))

	// The device went away on its own; the port is still on the bridge.
	require.NoError(t, n.Setup(ctx))
	delete(host.links, "tap-a")
	require.NoError(t, n.Cleanup(ctx), "the TAP device is already gone")
	assert.False(t, db.has("tap-a"))
	assert.Empty(t, n.GetTAPName())
}

// Start raises the TAP of the first interface and no interface that is held
// down, on the first start and on the next one.
func TestStart_RaisesNoHeldInterface(t *testing.T) {
	config := fakeQEMUConfig(t, "#!/bin/sh\nexit 0\n")
	config.NetworkMode = "tap"
	config.TapDevice = "lo" // exists on every host, so Start does not wait for it
	config.Interfaces = []NetworkInterface{
		{ID: "held", TapDevice: "tap-held", MACAddress: "52:54:00:00:00:02", RootPort: "rp1", HoldDown: true},
		{ID: "plain", TapDevice: "tap-plain", MACAddress: "52:54:00:00:00:03", RootPort: "rp2"},
	}
	var raised []string
	config.RaiseLink = func(link string) error {
		raised = append(raised, link)
		return nil
	}
	for range 2 {
		raised = nil
		vm, err := NewVM(config, nil)
		require.NoError(t, err)
		require.NoError(t, vm.Start(context.Background(), string(BootModeBoot)))
		require.NoError(t, vm.Wait())
		assert.Equal(t, []string{"lo", "tap-plain"}, raised)
	}
}
