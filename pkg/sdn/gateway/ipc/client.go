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

package ipc

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/stats"

	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// Client is the supervisor's (or a parser process's) handle on one child's
// socket.
type Client struct {
	path     string
	conn     *grpc.ClientConn
	begun    *connectionCount
	control  ipcv1.ProcessControlServiceClient
	datapath ipcv1.DatapathServiceClient
	vpnPlane ipcv1.VPNPlaneServiceClient
	services ipcv1.GatewayServicesServiceClient
	routes   ipcv1.RouteServiceClient
}

// Reconnect backoff for the child's socket. gRPC's default backoff starts at
// one second and grows by 1.6x, so a supervisor that dials a freshly
// launched child before it listens stays shut out for 1s, 2.6s, 5.2s, 9.3s
// after its first refused connect: a child that takes a little over five
// seconds to listen is not reached until about nine, against a ten second
// ready timeout. A refused connect on a local socket costs nothing, so the
// retry follows the supervisor's own poll instead.
const (
	reconnectBaseDelay = 20 * time.Millisecond
	reconnectMaxDelay  = 200 * time.Millisecond
	// minConnectTimeout is gRPC's own default.
	minConnectTimeout = 20 * time.Second
)

// Dial connects to the Unix socket at path. The connection is lazy: the
// first RPC fails with the transport error when nothing listens yet, and the
// channel retries within reconnectMaxDelay once something does.
func Dial(path string) (*Client, error) {
	if path == "" {
		return nil, &ErrSocketPath{Path: path, Op: "dial", Cause: ErrEmptySocketPath}
	}
	begun := newConnectionCount()
	conn, err := grpc.NewClient("unix:"+path,
		grpc.WithStatsHandler(begun),
		grpc.WithTransportCredentials(peercred.NewUnixTransportCredentials()),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: backoff.Config{
				BaseDelay:  reconnectBaseDelay,
				Multiplier: backoff.DefaultConfig.Multiplier,
				Jitter:     backoff.DefaultConfig.Jitter,
				MaxDelay:   reconnectMaxDelay,
			},
			// Left zero, a connect attempt would get only the backoff
			// delay to finish its handshake.
			MinConnectTimeout: minConnectTimeout,
		}),
	)
	if err != nil {
		return nil, &ErrSocketPath{Path: path, Op: "dial", Cause: err}
	}
	return &Client{
		path:     path,
		conn:     conn,
		begun:    begun,
		control:  ipcv1.NewProcessControlServiceClient(conn),
		datapath: ipcv1.NewDatapathServiceClient(conn),
		vpnPlane: ipcv1.NewVPNPlaneServiceClient(conn),
		services: ipcv1.NewGatewayServicesServiceClient(conn),
		routes:   ipcv1.NewRouteServiceClient(conn),
	}, nil
}

// connectionCount numbers the connections a Client makes to its socket, from
// one. It is the client's stats handler: gRPC replaces a lost connection
// without telling the caller, and reports only here that a new one began.
type connectionCount struct {
	mu   sync.Mutex
	last uint64
	// current is cancelled when the connection after last begins.
	current context.Context
	end     context.CancelFunc
}

func newConnectionCount() *connectionCount {
	c := &connectionCount{}
	c.current, c.end = context.WithCancel(context.Background())
	return c
}

// latest returns the number of the last connection that began, zero before
// the first, and a context cancelled when the next one begins.
func (c *connectionCount) latest() (uint64, context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last, c.current
}

// HandleConn implements stats.Handler.
func (c *connectionCount) HandleConn(_ context.Context, event stats.ConnStats) {
	if _, ok := event.(*stats.ConnBegin); !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last++
	c.end()
	c.current, c.end = context.WithCancel(context.Background())
}

// TagConn implements stats.Handler.
func (c *connectionCount) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}

// TagRPC implements stats.Handler.
func (c *connectionCount) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

// HandleRPC implements stats.Handler.
func (c *connectionCount) HandleRPC(context.Context, stats.RPCStats) {}

// WaitPeerConnection waits until the client is connected to the socket over
// a connection numbered above after, and returns that connection's number.
// Connections are numbered from one, so a caller that passes the number it
// was last given returns once for each replacement, and a child that restarts
// is always a replacement. While it waits it connects again by itself: a lost
// connection is replaced without an RPC asking for it. It fails with ctx's
// error, or with ErrClientClosed once Close was called.
func (c *Client) WaitPeerConnection(ctx context.Context, after uint64) (uint64, error) {
	for {
		number, current := c.begun.latest()
		state := c.conn.GetState()
		switch state {
		case connectivity.Ready:
			if number > after {
				return number, nil
			}
		case connectivity.Idle:
			c.conn.Connect()
		case connectivity.Shutdown:
			return 0, ErrClientClosed
		}
		// The state alone can miss a connection replaced between two
		// looks at it; the count cannot.
		wait, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(current, cancel)
		c.conn.WaitForStateChange(wait, state)
		stop()
		cancel()
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
}

// Status returns the child's state and per-service reports.
func (c *Client) Status(ctx context.Context) (*ipcv1.StatusResponse, error) {
	return c.control.Status(ctx, &ipcv1.StatusRequest{})
}

// SetPeers replaces the services the child admits by registered identity,
// sent in name order.
func (c *Client) SetPeers(ctx context.Context, peers map[string]peercred.PidfdIdentity) error {
	req := &ipcv1.SetPeersRequest{Peers: make([]*ipcv1.Peer, 0, len(peers))}
	for _, name := range slices.Sorted(maps.Keys(peers)) {
		id := peers[name]
		req.Peers = append(req.Peers, &ipcv1.Peer{Name: name, Dev: id.Dev, Ino: id.Ino})
	}
	_, err := c.control.SetPeers(ctx, req)
	return err
}

// Snapshot returns the child's telemetry snapshot.
func (c *Client) Snapshot(ctx context.Context) (*gwstate.Snapshot, error) {
	resp, err := c.control.Snapshot(ctx, &ipcv1.SnapshotRequest{})
	if err != nil {
		return nil, err
	}
	var snap gwstate.Snapshot
	if err := json.Unmarshal(resp.GetSnapshotJson(), &snap); err != nil {
		return nil, &ErrDocument{Document: "snapshot", Cause: err}
	}
	return &snap, nil
}

// ApplyDesired forwards the desired configuration to the datapath process.
// The returned state is what the child recorded; a non-nil error of type
// *ErrRemoteApply carries the child's apply failure beside that state.
func (c *Client) ApplyDesired(ctx context.Context, desired *gwstate.DesiredConfig) (gwstate.DesiredConfigState, error) {
	body, err := json.Marshal(desired)
	if err != nil {
		return gwstate.DesiredConfigState{}, &ErrDocument{Document: "desired config", Cause: err}
	}
	resp, err := c.datapath.ApplyDesired(ctx, &ipcv1.ApplyDesiredRequest{DesiredJson: body})
	if err != nil {
		return gwstate.DesiredConfigState{}, err
	}
	var state gwstate.DesiredConfigState
	if err := json.Unmarshal(resp.GetStateJson(), &state); err != nil {
		return gwstate.DesiredConfigState{}, &ErrDocument{Document: "desired config state", Cause: err}
	}
	if resp.GetApplyError() != "" {
		return state, &ErrRemoteApply{Message: resp.GetApplyError()}
	}
	return state, nil
}

// InstallVPNPeer asks the `wireguard` process (VPNPlaneService) to install
// a VPN peer. A plane's refusal is in the response; the error is the RPC's
// own. *Client is the transport vpn.DatapathPlane forwards over.
func (c *Client) InstallVPNPeer(ctx context.Context, req *ipcv1.InstallVPNPeerRequest) (*ipcv1.InstallVPNPeerResponse, error) {
	return c.vpnPlane.InstallVPNPeer(ctx, req)
}

// RemoveVPNPeer asks the `wireguard` process to remove a VPN peer, the same
// way as InstallVPNPeer.
func (c *Client) RemoveVPNPeer(ctx context.Context, req *ipcv1.RemoveVPNPeerRequest) (*ipcv1.RemoveVPNPeerResponse, error) {
	return c.vpnPlane.RemoveVPNPeer(ctx, req)
}

// ReconcileVPNPeers asks the `wireguard` process to remove every VPN peer of
// a plane whose lease is not in the request.
func (c *Client) ReconcileVPNPeers(ctx context.Context, req *ipcv1.ReconcileVPNPeersRequest) (*ipcv1.ReconcileVPNPeersResponse, error) {
	return c.vpnPlane.ReconcileVPNPeers(ctx, req)
}

// RenewVPNPeer asks the `wireguard` process to extend the deadline of a peer
// it already holds.
func (c *Client) RenewVPNPeer(ctx context.Context, req *ipcv1.RenewVPNPeerRequest) (*ipcv1.RenewVPNPeerResponse, error) {
	return c.vpnPlane.RenewVPNPeer(ctx, req)
}

// Close releases the connection.
func (c *Client) Close() error {
	return c.conn.Close()
}
