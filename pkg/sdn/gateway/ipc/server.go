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

// Package ipc is the gatewayd supervisor <-> service-process contract
// (#557): gRPC over a Unix socket, authenticated only by the kernel's
// SO_PEERCRED. A `gatewayd service run <process>` child serves it; the
// supervisor and, for the datapath process, the parser children call it.
package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// Node is what the server reports and drives: the child's own gateway.
// *gateway.Gateway satisfies it.
type Node interface {
	GetState() gateway.GatewayState
	ServiceReports() []gateway.ServiceReport
	Snapshot() *gwstate.Snapshot
	Apply(ctx context.Context, desired *gwstate.DesiredConfig) error
	DesiredConfigState() gwstate.DesiredConfigState
}

// VPNPlanes is the VPN data plane host the datapath child serves the peer
// RPCs from; *vpn.PlaneHost satisfies it. A refusal travels in the
// response.
type VPNPlanes interface {
	InstallVPNPeer(ctx context.Context, req *ipcv1.InstallVPNPeerRequest) *ipcv1.InstallVPNPeerResponse
	RemoveVPNPeer(ctx context.Context, req *ipcv1.RemoveVPNPeerRequest) *ipcv1.RemoveVPNPeerResponse
	ReconcileVPNPeers(ctx context.Context, req *ipcv1.ReconcileVPNPeersRequest) *ipcv1.ReconcileVPNPeersResponse
}

// vpnPlanes boxes a VPNPlanes for Server's atomic pointer.
type vpnPlanes struct{ host VPNPlanes }

// noVPNPlanes is the refusal of a process that hosts no VPN data plane.
func noVPNPlanes() *ipcv1.VPNPeerRefusal {
	return &ipcv1.VPNPeerRefusal{
		Class:  ipcv1.VPNPeerRefusalClass_VPN_PEER_REFUSAL_CLASS_UNAVAILABLE,
		Reason: "this process hosts no VPN data plane",
	}
}

// stateToProto maps the gateway state machine onto the wire enum.
var stateToProto = map[gateway.GatewayState]ipcv1.ProcessState{
	gateway.GatewayStateUnknown:      ipcv1.ProcessState_PROCESS_STATE_UNSPECIFIED,
	gateway.GatewayStateInitializing: ipcv1.ProcessState_PROCESS_STATE_INITIALIZING,
	gateway.GatewayStateRunning:      ipcv1.ProcessState_PROCESS_STATE_RUNNING,
	gateway.GatewayStateDegraded:     ipcv1.ProcessState_PROCESS_STATE_DEGRADED,
	gateway.GatewayStateStopping:     ipcv1.ProcessState_PROCESS_STATE_STOPPING,
	gateway.GatewayStateStopped:      ipcv1.ProcessState_PROCESS_STATE_STOPPED,
	gateway.GatewayStateError:        ipcv1.ProcessState_PROCESS_STATE_ERROR,
}

// Server serves ProcessControlService and DatapathService for one child
// process over a Unix socket.
type Server struct {
	ipcv1.UnimplementedProcessControlServiceServer
	ipcv1.UnimplementedDatapathServiceServer
	ipcv1.UnimplementedVPNPlaneServiceServer
	ipcv1.UnimplementedGatewayServicesServiceServer
	ipcv1.UnimplementedRouteServiceServer

	node     Node
	policy   Policy
	grpc     *grpc.Server
	listener net.Listener
	startErr atomic.Pointer[string]
	vpn      atomic.Pointer[vpnPlanes]
	// planesFailed is the reason this process's planes failed to start;
	// while it is set no peer withdrawal is confirmed without planes.
	planesFailed atomic.Pointer[string]
	services     atomic.Pointer[Services]
	routes       routeSessions
	// serving ends when Stop is called and ends every open feed.
	serving   context.Context
	endFeeds  context.CancelFunc
	openFeeds atomic.Int32
	// chown is os.Chown; a test replaces it to stand for a process that
	// holds neither CAP_CHOWN nor membership of the socket group.
	chown func(name string, uid, gid int) error
	// identity holds the services SetPeers registered: policy.Identity,
	// which binds every connection, or under uid admission a registry
	// with no supervisor that only records them.
	identity *Identity
	// desired keeps the applied desired configuration on disk; nil keeps none.
	desired *desiredKeeper
}

// NewServer builds a server for node under policy. Nothing listens until
// Listen.
func NewServer(node Node, policy Policy) *Server {
	s := newServer(node, policy)
	ipcv1.RegisterProcessControlServiceServer(s.grpc, s)
	ipcv1.RegisterDatapathServiceServer(s.grpc, s)
	ipcv1.RegisterVPNPlaneServiceServer(s.grpc, s)
	ipcv1.RegisterGatewayServicesServiceServer(s.grpc, s)
	ipcv1.RegisterRouteServiceServer(s.grpc, s)
	return s
}

// NewConfigurationServer builds the server of SupervisorSocket. It answers
// BGPStatus from bgp and RoutingProcess from routing, the identity of the
// routing process that runs now or the zero value, and nothing else, whoever
// calls: the kernel processes run under the supervisor's own user ID, so
// admitting that ID to any other method would hand them the supervisor's
// gateway.
func NewConfigurationServer(bgp BGP, routing func() peercred.PidfdIdentity, policy Policy) *Server {
	s := newServer(nil, policy)
	s.SetServices(Services{BGP: bgp})
	ipcv1.RegisterGatewayServicesServiceServer(s.grpc, configurationService{server: s, routing: routing})
	return s
}

// configurationService is GatewayServicesService with BGPStatus and
// RoutingProcess as its only implemented methods.
type configurationService struct {
	ipcv1.UnimplementedGatewayServicesServiceServer
	server  *Server
	routing func() peercred.PidfdIdentity
}

// BGPStatus says whether the gateway has a bgp: section.
func (c configurationService) BGPStatus(ctx context.Context, req *ipcv1.BGPStatusRequest) (*ipcv1.BGPStatusResponse, error) {
	return c.server.BGPStatus(ctx, req)
}

// RoutingProcess names the routing process that runs now.
func (c configurationService) RoutingProcess(context.Context, *ipcv1.RoutingProcessRequest) (*ipcv1.RoutingProcessResponse, error) {
	id := c.routing()
	return &ipcv1.RoutingProcessResponse{Dev: id.Dev, Ino: id.Ino}, nil
}

// newServer builds a server that admits callers under policy and serves no
// service yet.
func newServer(node Node, policy Policy) *Server {
	s := &Server{node: node, policy: policy, chown: os.Chown, identity: policy.Identity}
	s.serving, s.endFeeds = context.WithCancel(context.Background())
	creds := peercred.NewUnixTransportCredentials(peercred.WithRequireCredentials(true))
	if s.identity != nil {
		// Registered identity: every connection carries its peer's pidfd
		// and is bound at accept.
		creds = newIdentityCredentials(s.identity)
	} else {
		// Uid admission: SetPeers is recorded and binds nothing.
		s.identity, _ = NewIdentity(nil)
	}
	s.grpc = grpc.NewServer(
		grpc.Creds(creds),
		grpc.ChainUnaryInterceptor(
			peercred.UnixCredentialsUnaryInterceptorRequired(),
			policy.unaryInterceptor(),
		),
		grpc.ChainStreamInterceptor(
			peercred.UnixCredentialsStreamInterceptorRequired(),
			policy.streamInterceptor(),
		),
	)
	return s
}

// SetStartError records the child's Gateway.Start failure so Status can
// carry it to the supervisor; nil clears it.
func (s *Server) SetStartError(err error) {
	if err == nil {
		s.startErr.Store(nil)
		return
	}
	text := err.Error()
	s.startErr.Store(&text)
}

// SetVPNPlanes makes the server answer the VPN peer RPCs from host; nil
// withdraws it. Until it is set, every peer RPC is refused UNAVAILABLE.
func (s *Server) SetVPNPlanes(host VPNPlanes) {
	if host == nil {
		s.vpn.Store(nil)
		return
	}
	s.planesFailed.Store(nil)
	s.vpn.Store(&vpnPlanes{host: host})
}

// SetVPNPlanesFailed records that this process's VPN planes failed to start
// with err: a predecessor's peers may still be in the kernel, so withdrawing
// every peer of a plane is refused UNAVAILABLE, naming err, until planes are
// set. A nil err clears the record.
func (s *Server) SetVPNPlanesFailed(err error) {
	if err == nil {
		s.planesFailed.Store(nil)
		return
	}
	text := err.Error()
	s.planesFailed.Store(&text)
}

// Listen binds the Unix socket at path with the given mode and group. A
// stale socket file from a previous instance is removed first; any other
// file at the path is an error. gid < 0 leaves the group as created; a socket
// that already has group gid — every socket bound in the supervisor's setgid
// control-socket directory — is not chowned.
func (s *Server) Listen(path string, mode os.FileMode, gid int) error {
	if err := CheckSocketPath(path); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return &ErrSocketPath{Path: path, Op: "refusing to replace non-socket", Cause: os.ErrExist}
		}
		if err := os.Remove(path); err != nil {
			return &ErrSocketPath{Path: path, Op: "remove stale socket", Cause: err}
		}
	} else if !os.IsNotExist(err) {
		return &ErrSocketPath{Path: path, Op: "stat", Cause: err}
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return &ErrSocketPath{Path: path, Op: "listen", Cause: err}
	}
	if gid >= 0 {
		if err := s.ensureSocketGroup(path, gid); err != nil {
			_ = listener.Close()
			return err
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		_ = listener.Close()
		return &ErrSocketPath{Path: path, Op: "chmod", Cause: err}
	}
	s.listener = listener
	return nil
}

// ensureSocketGroup gives the bound socket at path the group gid. A socket
// bound in a setgid directory owned by gid has it from the kernel already,
// and the chown is skipped: the datapath child stays uid 0 but keeps no
// CAP_CHOWN and is not in the service group, so it could not make it.
func (s *Server) ensureSocketGroup(path string, gid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return &ErrSocketPath{Path: path, Op: "stat", Cause: err}
	}
	got := -1
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		got = int(stat.Gid)
	}
	if got == gid {
		return nil
	}
	if err := s.chown(path, -1, gid); err != nil {
		return &ErrSocketGroup{Path: path, Want: gid, Got: got, Cause: err}
	}
	return nil
}

// Serve accepts connections until Stop. It returns nil after a Stop.
func (s *Server) Serve() error {
	if s.listener == nil {
		return &ErrServerNotListening{}
	}
	if err := s.grpc.Serve(s.listener); err != nil && err != grpc.ErrServerStopped {
		return err
	}
	return nil
}

// feedStopWait is how long Stop waits for a feed whose producer does not read.
const feedStopWait = 2 * time.Second

// Stop stops serving and closes the socket. It ends the open feeds and waits
// for the calls in progress.
func (s *Server) Stop() {
	s.endFeeds()
	// A feed whose producer does not read is held in Send until its
	// connection closes.
	force := time.AfterFunc(feedStopWait, func() {
		if s.openFeeds.Load() > 0 {
			s.grpc.Stop()
		}
	})
	defer force.Stop()
	s.grpc.GracefulStop()
}

// Addr returns the bound socket path, or "" before Listen.
func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Status implements ProcessControlService.
func (s *Server) Status(context.Context, *ipcv1.StatusRequest) (*ipcv1.StatusResponse, error) {
	reports := s.node.ServiceReports()
	resp := &ipcv1.StatusResponse{
		State:    stateToProto[s.node.GetState()],
		Services: make([]*ipcv1.ServiceStatus, 0, len(reports)),
	}
	for _, r := range reports {
		status := &ipcv1.ServiceStatus{Name: r.Name, Active: r.Active, Healthy: r.Health == nil}
		if r.Health != nil {
			status.HealthError = r.Health.Error()
		}
		resp.Services = append(resp.Services, status)
	}
	if text := s.startErr.Load(); text != nil {
		resp.StartError = *text
	} else {
		resp.StartError = s.desired.report()
	}
	return resp, nil
}

// SetPeers replaces the services this process admits by registered
// identity. A malformed registration is refused whole with
// InvalidArgument and the previous one stands.
func (s *Server) SetPeers(_ context.Context, req *ipcv1.SetPeersRequest) (*ipcv1.SetPeersResponse, error) {
	peers := make(map[string]peercred.PidfdIdentity, len(req.GetPeers()))
	for _, p := range req.GetPeers() {
		if _, dup := peers[p.GetName()]; dup {
			err := &ErrInvalidPeers{Reason: "peer " + p.GetName() + " is named twice"}
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		peers[p.GetName()] = peercred.PidfdIdentity{Dev: p.GetDev(), Ino: p.GetIno()}
	}
	if err := s.identity.SetPeers(peers); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return &ipcv1.SetPeersResponse{}, nil
}

// Peers returns the services SetPeers registered and whether it has been
// called.
func (s *Server) Peers() (map[string]peercred.PidfdIdentity, bool) {
	return s.identity.Peers()
}

// Snapshot implements ProcessControlService.
func (s *Server) Snapshot(context.Context, *ipcv1.SnapshotRequest) (*ipcv1.SnapshotResponse, error) {
	body, err := json.Marshal(s.node.Snapshot())
	if err != nil {
		return nil, &ErrDocument{Document: "snapshot", Cause: err}
	}
	return &ipcv1.SnapshotResponse{SnapshotJson: body}, nil
}

// ApplyDesired implements DatapathService: the document is applied through
// the child's gateway and the reconciliation state is returned with the
// apply error beside it, so a failed apply still reports what it recorded.
func (s *Server) ApplyDesired(ctx context.Context, req *ipcv1.ApplyDesiredRequest) (*ipcv1.ApplyDesiredResponse, error) {
	var desired gwstate.DesiredConfig
	if err := json.Unmarshal(req.GetDesiredJson(), &desired); err != nil {
		return nil, &ErrDocument{Document: "desired config", Cause: err}
	}
	applyErr := s.applyAndKeep(ctx, &desired)
	state, err := json.Marshal(s.node.DesiredConfigState())
	if err != nil {
		return nil, &ErrDocument{Document: "desired config state", Cause: err}
	}
	resp := &ipcv1.ApplyDesiredResponse{StateJson: state}
	if applyErr != nil {
		resp.ApplyError = applyErr.Error()
	}
	return resp, nil
}

// ErrDesiredFile reports a kept desired configuration that could not be read,
// applied or written.
type ErrDesiredFile struct {
	Path  string
	Op    string
	Cause error
}

func (e *ErrDesiredFile) Error() string {
	return fmt.Sprintf("gatewayd ipc: %s kept desired config %q: %v", e.Op, e.Path, e.Cause)
}

func (e *ErrDesiredFile) Unwrap() error {
	return e.Cause
}

// ErrDesiredFileNoSections is the cause of an ErrDesiredFile for a file that
// parses and holds no section. None is ever written, so it is damage and not
// an empty configuration.
var ErrDesiredFileNoSections = errors.New("the file holds no load-balancer or NAT section")

// desiredKeeper keeps the sections a process applied in one file. A nil
// keeper keeps nothing.
type desiredKeeper struct {
	path    string
	applied func() *gwstate.DesiredConfig
	logger  *slog.Logger
	// failure is why the file is not the applied configuration; nil when
	// it is.
	failure atomic.Pointer[string]

	// mu orders the applies: RestoreDesired never overwrites a document the
	// supervisor sent. It guards the fields below.
	mu sync.Mutex
	// replaced is set once a document of the supervisor was applied.
	replaced bool
	// kept is the file's content, nil when it is absent or unknown.
	kept []byte
}

// KeepDesired makes the server keep what applied returns in the file at path
// after every document it applied, for RestoreDesired to apply at the next
// start. An empty path keeps nothing. Call it before Serve.
func (s *Server) KeepDesired(path string, applied func() *gwstate.DesiredConfig, logger *slog.Logger) {
	if path == "" {
		return
	}
	s.desired = &desiredKeeper{path: path, applied: applied, logger: logger}
}

// RestoreDesired applies the kept desired configuration, once the node has
// started. It does nothing when no file is there, or when a document from the
// supervisor was applied first. A file that cannot be read, parsed or applied
// is left in place, returned as *ErrDesiredFile and carried by Status until a
// document from the supervisor replaces it.
func (s *Server) RestoreDesired(ctx context.Context) error {
	k := s.desired
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.replaced {
		return nil
	}
	data, err := os.ReadFile(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return k.fail("read", err)
	}
	desired, err := gwstate.DecodeDesiredConfig(data)
	if err != nil {
		return k.fail("parse", err)
	}
	if desired.LoadBalancer == nil && desired.NAT == nil {
		return k.fail("parse", ErrDesiredFileNoSections)
	}
	if err := s.node.Apply(ctx, desired); err != nil {
		return k.fail("apply", err)
	}
	k.kept = data
	return nil
}

// applyAndKeep applies a document of the supervisor and keeps what was
// applied. A failed apply leaves the file as it was. A failed write does not
// fail the apply, which would take a child that serves its configuration for
// one that does not: it is logged, carried by Status, and tried again at the
// next document, a repeated one included.
func (s *Server) applyAndKeep(ctx context.Context, desired *gwstate.DesiredConfig) error {
	k := s.desired
	if k == nil {
		return s.node.Apply(ctx, desired)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := s.node.Apply(ctx, desired); err != nil {
		return err
	}
	k.replaced = true
	if err := k.keep(); err != nil {
		k.logger.Error("Applied desired config is not kept for the next start", slog.Any("error", err))
	}
	return nil
}

// report is the failure Status carries, or "".
func (k *desiredKeeper) report() string {
	if k == nil {
		return ""
	}
	if text := k.failure.Load(); text != nil {
		return *text
	}
	return ""
}

// fail records and returns the failure of op on the file.
func (k *desiredKeeper) fail(op string, cause error) error {
	err := &ErrDesiredFile{Path: k.path, Op: op, Cause: cause}
	text := err.Error()
	k.failure.Store(&text)
	return err
}

// keep makes the file hold the applied sections, or removes it when none was
// applied. The caller holds mu.
func (k *desiredKeeper) keep() error {
	sections := k.applied()
	if sections == nil || (sections.LoadBalancer == nil && sections.NAT == nil) {
		if err := os.Remove(k.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return k.fail("remove", err)
		}
		k.kept = nil
		k.failure.Store(nil)
		return nil
	}
	data, err := json.Marshal(sections)
	if err != nil {
		return k.fail("encode", err)
	}
	if k.kept == nil || !bytes.Equal(data, k.kept) {
		if err := replaceFile(k.path, data); err != nil {
			return k.fail("write", err)
		}
		k.kept = data
	}
	k.failure.Store(nil)
	return nil
}

// replaceFile puts data at path, mode 0600, by writing a new file beside it
// and renaming it: a crash leaves the old content or the new, never a part.
func replaceFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	// os.CreateTemp creates the file with mode 0600.
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// InstallVPNPeer implements VPNPlaneService through the hosted VPN planes.
func (s *Server) InstallVPNPeer(ctx context.Context, req *ipcv1.InstallVPNPeerRequest) (*ipcv1.InstallVPNPeerResponse, error) {
	planes := s.vpn.Load()
	if planes == nil {
		return &ipcv1.InstallVPNPeerResponse{Refusal: noVPNPlanes()}, nil
	}
	return planes.host.InstallVPNPeer(ctx, req), nil
}

// RemoveVPNPeer implements VPNPlaneService through the hosted VPN planes.
func (s *Server) RemoveVPNPeer(ctx context.Context, req *ipcv1.RemoveVPNPeerRequest) (*ipcv1.RemoveVPNPeerResponse, error) {
	planes := s.vpn.Load()
	if planes == nil {
		return &ipcv1.RemoveVPNPeerResponse{Refusal: noVPNPlanes()}, nil
	}
	return planes.host.RemoveVPNPeer(ctx, req), nil
}

// ReconcileVPNPeers implements VPNPlaneService through the hosted VPN planes.
func (s *Server) ReconcileVPNPeers(ctx context.Context, req *ipcv1.ReconcileVPNPeersRequest) (*ipcv1.ReconcileVPNPeersResponse, error) {
	planes := s.vpn.Load()
	if planes == nil {
		// A process hosting no plane, and whose planes did not fail to
		// start, holds no peer (a kernel-class child with no plane removes
		// any stale hub before it serves), so withdrawing every peer of a
		// named plane is already done: the supervisor's withdrawal for a
		// given-up vpn child must be able to finish. A failed plane start
		// may leave a predecessor's peers in place, so it refuses until
		// planes are set; keeping a peer, or naming no plane, still refuses.
		if failed := s.planesFailed.Load(); failed != nil {
			return &ipcv1.ReconcileVPNPeersResponse{Refusal: &ipcv1.VPNPeerRefusal{
				Class:  ipcv1.VPNPeerRefusalClass_VPN_PEER_REFUSAL_CLASS_UNAVAILABLE,
				Reason: "the VPN data planes failed to start: " + *failed,
			}}, nil
		}
		if req.GetDataPlane() != "" && len(req.GetLeaseIds()) == 0 {
			return &ipcv1.ReconcileVPNPeersResponse{}, nil
		}
		return &ipcv1.ReconcileVPNPeersResponse{Refusal: noVPNPlanes()}, nil
	}
	return planes.host.ReconcileVPNPeers(ctx, req), nil
}

// VPNPeerRenewer is the optional VPNPlanes extension that extends a held
// peer's deadline. Hosted planes that do not implement it refuse every
// renewal UNAVAILABLE, so the old deadline stands (fail closed).
type VPNPeerRenewer interface {
	RenewVPNPeer(ctx context.Context, req *ipcv1.RenewVPNPeerRequest) *ipcv1.RenewVPNPeerResponse
}

// RenewVPNPeer implements VPNPlaneService through the hosted VPN planes.
func (s *Server) RenewVPNPeer(ctx context.Context, req *ipcv1.RenewVPNPeerRequest) (*ipcv1.RenewVPNPeerResponse, error) {
	planes := s.vpn.Load()
	if planes == nil {
		return &ipcv1.RenewVPNPeerResponse{Refusal: noVPNPlanes()}, nil
	}
	renewer, ok := planes.host.(VPNPeerRenewer)
	if !ok {
		return &ipcv1.RenewVPNPeerResponse{Refusal: &ipcv1.VPNPeerRefusal{
			Class:  ipcv1.VPNPeerRefusalClass_VPN_PEER_REFUSAL_CLASS_UNAVAILABLE,
			Reason: "this process's VPN data planes do not renew peers",
		}}, nil
	}
	return renewer.RenewVPNPeer(ctx, req), nil
}
