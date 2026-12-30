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
	"errors"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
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

// SupervisorSocket is the name of the supervisor's own socket, which it puts
// beside its children's.
const SupervisorSocket = "supervisor.sock"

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
	return dial(path)
}

// DialSupervised is Dial for the socket gatewayd's supervisor binds itself.
// The kernel processes run under the supervisor's user ID, so they can replace
// the socket's directory entry, with one of their own or with another
// gateway's. Every connection is therefore refused unless the kernel says that
// the listener bound this very path and holds CAP_SETPCAP: the supervisor
// needs it to start a child, and no child keeps it. A relative path is taken
// from the working directory at this call. The bound path has to be absolute,
// and no symbolic link is resolved in either. The supervisor has to be visible
// in this process's PID namespace and share its view of the file system: the
// same path in another mount namespace may be another gateway's.
func DialSupervised(path string) (*Client, error) {
	return dialSupervised(path, effectiveCapabilities)
}

// dialSupervised is DialSupervised with the listener's capabilities read by
// capabilities.
func dialSupervised(path string, capabilities func(pid int32) (uint64, error)) (*Client, error) {
	if path == "" {
		return nil, &ErrSocketPath{Path: path, Op: "dial", Cause: ErrEmptySocketPath}
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, &ErrSocketPath{Path: path, Op: "resolve", Cause: err}
	}
	if err := CheckSocketPath(absolute); err != nil {
		return nil, err
	}
	return dial(absolute, grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return dialSupervisor(ctx, absolute, capabilities)
	}))
}

// dialSupervisor is dialOwned with the listener verified as the supervisor.
func dialSupervisor(ctx context.Context, path string, capabilities func(pid int32) (uint64, error)) (net.Conn, error) {
	conn, _, err := dialOwned(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := verifySupervisor(path, conn, capabilities); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}

// verifySupervisor refuses a connection whose listener did not bind path, an
// absolute one, or lacks the capability that only the supervisor keeps.
func verifySupervisor(path string, conn net.Conn, capabilities func(pid int32) (uint64, error)) error {
	// The address of the peer is the name it bound, which renaming the
	// socket does not change.
	bound := conn.RemoteAddr().String()
	if !filepath.IsAbs(bound) {
		return &ErrSocketUntrusted{Path: path, Reason: fmt.Sprintf("its listener bound %q, which is not absolute and may be another gateway's", bound)}
	}
	if filepath.Clean(bound) != filepath.Clean(path) {
		return &ErrSocketUntrusted{Path: path, Reason: fmt.Sprintf("its listener bound %q", bound)}
	}
	pidfd, _, err := peercred.ReadPeerPidfd(conn)
	if err != nil {
		return &ErrSocketPath{Path: path, Op: "identify the listener of", Cause: err}
	}
	defer func() { _ = pidfd.Close() }()
	listener, err := peercred.ExtractUnixCredentials(conn)
	if err != nil {
		return &ErrSocketPath{Path: path, Op: "identify the listener of", Cause: err}
	}
	if listener.PID <= 0 {
		return &ErrSocketUntrusted{Path: path, Reason: "its listener is in another PID namespace"}
	}
	effective, err := capabilities(listener.PID)
	if err != nil {
		return &ErrSocketPath{Path: path, Op: "read the capabilities of the listener of", Cause: err}
	}
	// A pidfd polls readable once its process has exited. Until then no other
	// process has its PID, so the capabilities are the listener's.
	poll := []unix.PollFd{{Fd: int32(pidfd.Fd()), Events: unix.POLLIN}}
	exited, err := unix.Poll(poll, 0)
	// The Go runtime preempts with signals, which interrupt even this call.
	for errors.Is(err, unix.EINTR) {
		exited, err = unix.Poll(poll, 0)
	}
	if err != nil {
		return &ErrSocketPath{Path: path, Op: "check the listener of", Cause: err}
	}
	if exited != 0 {
		return &ErrSocketUntrusted{Path: path, Reason: "its listener has exited"}
	}
	if effective&(1<<unix.CAP_SETPCAP) == 0 {
		return &ErrSocketUntrusted{Path: path, Reason: "its listener lacks CAP_SETPCAP, which the supervisor holds"}
	}
	return nil
}

// effectiveCapabilities returns the effective capability set of process pid.
func effectiveCapabilities(pid int32) (uint64, error) {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3, Pid: pid}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return 0, err
	}
	return uint64(data[1].Effective)<<32 | uint64(data[0].Effective), nil
}

// DialRouting is Dial for the routing process's socket, which the
// supervisor takes over once the kernel has told it that the process it
// launched listens there. Ownership alone does not prove that takeover: the
// kernel processes run under the supervisor's user ID, so a socket they bind
// is the supervisor's too, and a routing process that was replaced may still
// listen on one. Every connection is therefore also refused unless the kernel
// names the routing process that supervisor reports at that moment as the
// listener. A routing process the supervisor has restarted is thus accepted
// on the next connection, and the one before it no longer is. A listener
// under the socket owner's user ID is refused whatever supervisor reports.
//
// The caller owns supervisor and keeps it open as long as the returned client.
func DialRouting(path string, supervisor *Client) (*Client, error) {
	return dial(path, grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return dialRouting(ctx, path, supervisor)
	}))
}

// dialRouting is dialVerified with the listener's user ID checked as well,
// before a byte is sent to it.
func dialRouting(ctx context.Context, path string, supervisor *Client) (net.Conn, error) {
	conn, owner, err := dialVerified(ctx, path, supervisor)
	if err != nil {
		return nil, err
	}
	listener, err := peercred.ExtractUnixCredentials(conn)
	if err != nil {
		err = &ErrSocketPath{Path: path, Op: "identify the listener of", Cause: err}
	} else {
		err = routingListener(path, owner, listener.UID)
	}
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}

// dialVerified is dialOwned with the listener compared with the routing
// process supervisor reports.
func dialVerified(ctx context.Context, path string, supervisor *Client) (net.Conn, uint32, error) {
	conn, owner, err := dialOwned(ctx, path)
	if err != nil {
		return nil, 0, err
	}
	if err := verifyListener(ctx, path, conn, supervisor); err != nil {
		return nil, 0, errors.Join(err, conn.Close())
	}
	return conn, owner, nil
}

// verifyListener refuses a connection whose listener is not the routing
// process that supervisor reports.
func verifyListener(ctx context.Context, path string, conn net.Conn, supervisor *Client) error {
	pidfd, listener, err := peercred.ReadPeerPidfd(conn)
	if err != nil {
		return &ErrSocketPath{Path: path, Op: "identify the listener of", Cause: err}
	}
	// The pidfd is held until the comparison is done.
	defer func() { _ = pidfd.Close() }()
	routing, err := supervisor.RoutingProcess(ctx)
	if err != nil {
		return &ErrSocketPath{Path: path, Op: "ask the supervisor for the process of", Cause: err}
	}
	if routing.IsZero() {
		return &ErrSocketUntrusted{Path: path, Reason: "the supervisor runs no routing process"}
	}
	if listener != routing {
		return &ErrSocketUntrusted{Path: path, Reason: "a process listens on it that is not the routing process the supervisor runs"}
	}
	return nil
}

// RoutingProcess returns the identity of the routing process that runs now,
// or the zero value when none does. Only the supervisor's socket answers it.
func (c *Client) RoutingProcess(ctx context.Context) (peercred.PidfdIdentity, error) {
	resp, err := c.services.RoutingProcess(ctx, &ipcv1.RoutingProcessRequest{})
	if err != nil {
		return peercred.PidfdIdentity{}, err
	}
	return peercred.PidfdIdentity{Dev: resp.GetDev(), Ino: resp.GetIno()}, nil
}

// routingListener refuses a listener that runs under the user ID of the
// socket's owner, the supervisor.
func routingListener(path string, owner, listener uint32) error {
	if listener == owner {
		return &ErrSocketUntrusted{Path: path, Reason: fmt.Sprintf("a process of uid %d listens on it, not the routing process the supervisor verified", listener)}
	}
	return nil
}

// dialOwned connects to the socket at path if the owner of its directory owns
// it, and returns that owner. The connection is made through the file that was
// checked, not its name.
func dialOwned(ctx context.Context, path string) (conn net.Conn, owner uint32, err error) {
	dir, err := unix.Open(filepath.Dir(path), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, &ErrSocketPath{Path: filepath.Dir(path), Op: "open", Cause: err}
	}
	defer func() { _ = unix.Close(dir) }()
	socket, err := unix.Openat(dir, filepath.Base(path), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, &ErrSocketPath{Path: path, Op: "open", Cause: err}
	}
	defer func() { _ = unix.Close(socket) }()

	var dirStat, socketStat unix.Stat_t
	if err := errors.Join(unix.Fstat(dir, &dirStat), unix.Fstat(socket, &socketStat)); err != nil {
		return nil, 0, &ErrSocketPath{Path: path, Op: "stat", Cause: err}
	}
	if err := ownedSocket(path, dirStat, socketStat); err != nil {
		return nil, 0, err
	}
	conn, err = (&net.Dialer{}).DialContext(ctx, "unix", "/proc/self/fd/"+strconv.Itoa(socket))
	return conn, dirStat.Uid, err
}

// ownedSocket refuses a file that is not a socket of the directory's owner,
// and a directory in which another account could replace that socket.
func ownedSocket(path string, dir, socket unix.Stat_t) error {
	if socket.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return &ErrSocketUntrusted{Path: path, Reason: "it is not a socket"}
	}
	if socket.Uid != dir.Uid {
		return &ErrSocketUntrusted{Path: path, Reason: fmt.Sprintf("uid %d owns it, not uid %d, which owns its directory", socket.Uid, dir.Uid)}
	}
	if dir.Mode&0o022 != 0 && dir.Mode&unix.S_ISVTX == 0 {
		return &ErrSocketUntrusted{Path: path, Reason: "its directory lets other accounts replace it"}
	}
	return nil
}

func dial(path string, opts ...grpc.DialOption) (*Client, error) {
	if path == "" {
		return nil, &ErrSocketPath{Path: path, Op: "dial", Cause: ErrEmptySocketPath}
	}
	begun := newConnectionCount()
	conn, err := grpc.NewClient("unix:"+path, append(opts,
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
	)...)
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
