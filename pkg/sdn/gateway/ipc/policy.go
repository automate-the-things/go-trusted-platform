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
	"slices"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// Policy names the kernel-verified uids each IPC method admits. The
// supervisor is root, so ControlUIDs is {0} unless a test says otherwise;
// DatapathUIDs additionally admits the parser processes' uid to the
// VPN plane surface (VPNPlaneService: InstallVPNPeer, RemoveVPNPeer,
// ReconcileVPNPeers and RenewVPNPeer), never ApplyDesired, which replaces
// the whole desired document and is the supervisor's alone. VPNPlaneService
// is served only where VPNPlane is set, the `wireguard` process's socket
// (ruling 942); every other socket refuses it to every uid. ReconcileVPNPeers is the bulk form of RemoveVPNPeer
// under the same admission: it removes only what a run of RemoveVPNPeer
// calls on the plane it names could remove, so it grants the parser uid
// nothing the per-peer verb does not already grant. PlatformUIDs admits platformd's uid to
// GatewayServicesService (#660), the live load-balancer, NAT64, perf and BGP
// surface, and to nothing else.
type Policy struct {
	// ControlUIDs may call every method. Empty means uid 0 only.
	ControlUIDs []uint32
	// DatapathUIDs may call the parser-facing VPNPlaneService methods in
	// addition to ControlUIDs, on a socket whose VPNPlane is set.
	DatapathUIDs []uint32
	// VPNPlane reports whether this socket is the `wireguard` process's,
	// the one VPNPlaneService is admitted on. False refuses VPNPlaneService
	// to every uid, the supervisor's included.
	VPNPlane bool
	// PlatformUIDs may call the GatewayServicesService methods in addition
	// to ControlUIDs. Empty admits no one beyond ControlUIDs: a platformd
	// running as root is already a control uid.
	PlatformUIDs []uint32

	// Identity, when set, admits by registered identity rather than uid
	// (docs/gateway/supervisor.md (f), "Caller identity"): every
	// connection is bound at accept to the supervisor (this process's
	// parent), to a service the supervisor registered with SetPeers, or to
	// none, by the pidfs inode of the connecting process's pidfd, and a
	// kernel without pidfs refuses every connection. ControlUIDs and
	// DatapathUIDs are then not consulted: the supervisor-only methods
	// admit the supervisor alone, whatever a caller's uid, and the VPN
	// plane admits the supervisor and the services VPNPeers names.
	// GatewayServicesService keeps its uid admission beside the supervisor
	// until platformd is the supervisor. Nil keeps uid admission.
	Identity *Identity
	// VPNPeers names the registered services admitted to VPNPlaneService
	// beside the supervisor under Identity: the vpn process on the
	// wireguard socket.
	VPNPeers []string
	// RouteProducers maps each registered service admitted to RouteService
	// to the one producer it is, on the `rib` process's socket. Empty, and
	// without Identity, no caller is a producer: a uid does not tell one
	// from another.
	RouteProducers map[string]rib.Producer
}

// routeProducer is the producer a connection's binding is, from the class
// table; ok is false for a binding that is none.
func (p Policy) routeProducer(bound Caller) (producer rib.Producer, ok bool) {
	if p.Identity == nil || bound.Peer == "" {
		return "", false
	}
	producer, ok = p.RouteProducers[bound.Peer]
	return producer, ok
}

// caller is what one call is admitted on: the kernel-verified uid and, under
// registered identity, the connection's binding.
type caller struct {
	uid   uint32
	bound Caller
}

// admission decides whether a caller may call one method.
type admission func(p Policy, c caller) bool

// supervisorOnly admits the supervisor alone: under registered identity
// the parent, otherwise the control uids.
func supervisorOnly(p Policy, c caller) bool {
	if p.Identity != nil {
		return c.bound.Supervisor
	}
	return admits(p.ControlUIDs, c.uid)
}

// supervisorOrParser admits the supervisor and the VPN plane's clients:
// under registered identity the services VPNPeers names, otherwise the
// parser class's uid.
func supervisorOrParser(p Policy, c caller) bool {
	if p.Identity != nil {
		return c.bound.Supervisor || (c.bound.Peer != "" && slices.Contains(p.VPNPeers, c.bound.Peer))
	}
	return admits(p.ControlUIDs, c.uid) || admits(p.DatapathUIDs, c.uid)
}

// vpnPlaneSupervisorOrParser admits supervisorOrParser to VPNPlaneService,
// and only on the `wireguard` process's socket (Policy.VPNPlane).
func vpnPlaneSupervisorOrParser(p Policy, c caller) bool {
	return p.VPNPlane && supervisorOrParser(p, c)
}

// supervisorOrPlatform admits the supervisor, the control uids and
// platformd's uids. The uids stay under registered identity until platformd
// is the supervisor and is admitted as one.
func supervisorOrPlatform(p Policy, c caller) bool {
	return c.bound.Supervisor || admits(p.ControlUIDs, c.uid) || slices.Contains(p.PlatformUIDs, c.uid)
}

// routeProducerOnly admits the route producers alone. The supervisor writes
// no routes, so it is refused too.
func routeProducerOnly(p Policy, c caller) bool {
	_, ok := p.routeProducer(c.bound)
	return ok
}

// methodAdmissions is the authorization table, keyed by the full gRPC
// method. A method it does not name is refused (ErrUnknownService), so a
// method added to the contract is closed until it is placed here.
var methodAdmissions = map[string]admission{
	ipcv1.ProcessControlService_Status_FullMethodName:   supervisorOnly,
	ipcv1.ProcessControlService_Snapshot_FullMethodName: supervisorOnly,
	ipcv1.ProcessControlService_SetPeers_FullMethodName: supervisorOnly,
	ipcv1.DatapathService_ApplyDesired_FullMethodName:   supervisorOnly,

	ipcv1.VPNPlaneService_InstallVPNPeer_FullMethodName:    vpnPlaneSupervisorOrParser,
	ipcv1.VPNPlaneService_RemoveVPNPeer_FullMethodName:     vpnPlaneSupervisorOrParser,
	ipcv1.VPNPlaneService_ReconcileVPNPeers_FullMethodName: vpnPlaneSupervisorOrParser,
	ipcv1.VPNPlaneService_RenewVPNPeer_FullMethodName:      vpnPlaneSupervisorOrParser,

	ipcv1.RouteService_Register_FullMethodName:       routeProducerOnly,
	ipcv1.RouteService_SyncRoutes_FullMethodName:     routeProducerOnly,
	ipcv1.RouteService_AddRoutes_FullMethodName:      routeProducerOnly,
	ipcv1.RouteService_WithdrawRoutes_FullMethodName: routeProducerOnly,
	ipcv1.RouteService_EndOfSync_FullMethodName:      routeProducerOnly,
	ipcv1.RouteService_WatchInstalled_FullMethodName: routeProducerOnly,
	ipcv1.RouteService_ListRoutes_FullMethodName:     supervisorOnly,

	ipcv1.GatewayServicesService_LBStatus_FullMethodName:       supervisorOrPlatform,
	ipcv1.GatewayServicesService_ListVIPs_FullMethodName:       supervisorOrPlatform,
	ipcv1.GatewayServicesService_GetVIP_FullMethodName:         supervisorOrPlatform,
	ipcv1.GatewayServicesService_AddVIP_FullMethodName:         supervisorOrPlatform,
	ipcv1.GatewayServicesService_RemoveVIP_FullMethodName:      supervisorOrPlatform,
	ipcv1.GatewayServicesService_SetVIPBackends_FullMethodName: supervisorOrPlatform,
	ipcv1.GatewayServicesService_NAT64Status_FullMethodName:    supervisorOrPlatform,
	ipcv1.GatewayServicesService_PerfFlows_FullMethodName:      supervisorOrPlatform,
	ipcv1.GatewayServicesService_PerfDatapath_FullMethodName:   supervisorOrPlatform,
	ipcv1.GatewayServicesService_PerfConntrack_FullMethodName:  supervisorOrPlatform,
	ipcv1.GatewayServicesService_BGPStatus_FullMethodName:      supervisorOrPlatform,
	ipcv1.GatewayServicesService_RoutingProcess_FullMethodName: supervisorOrPlatform,
	ipcv1.GatewayServicesService_BGPPeers_FullMethodName:       supervisorOrPlatform,
	ipcv1.GatewayServicesService_BGPPrefixes_FullMethodName:    supervisorOrPlatform,
	ipcv1.GatewayServicesService_BGPAnnounce_FullMethodName:    supervisorOrPlatform,
	ipcv1.GatewayServicesService_BGPWithdraw_FullMethodName:    supervisorOrPlatform,
}

// admits reports whether uid is in the list, treating an empty list as
// {0}.
func admits(uids []uint32, uid uint32) bool {
	if len(uids) == 0 {
		return uid == 0
	}
	for _, u := range uids {
		if u == uid {
			return true
		}
	}
	return false
}

// admit applies the authorization table to one full gRPC method
// ("/pkg.Service/Method").
func (p Policy) admit(method string, creds peercred.UnixCredentials) error {
	return p.admitCaller(method, creds, Caller{})
}

// admitCaller applies the authorization table to one call on a connection
// bound to bound (the zero Caller when unbound or under uid admission).
func (p Policy) admitCaller(method string, creds peercred.UnixCredentials, bound Caller) error {
	allowed, ok := methodAdmissions[method]
	if !ok {
		return &ErrUnknownService{Method: method}
	}
	if allowed(p, caller{uid: creds.UID, bound: bound}) {
		return nil
	}
	denied := &ErrPeerDenied{Method: method, UID: creds.UID, PID: creds.PID}
	if p.Identity != nil {
		denied.Bound = bound.String()
	}
	return denied
}

// unaryInterceptor enforces the policy on every unary RPC. It runs after
// the required peer-credential interceptor, so the credentials are in the
// context or the call never reached it.
func (p Policy) unaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := p.admitCall(ctx, info.FullMethod); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// streamInterceptor is unaryInterceptor for the streaming RPCs.
func (p Policy) streamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := p.admitCall(stream.Context(), info.FullMethod); err != nil {
			return err
		}
		return handler(srv, stream)
	}
}

// admitCall applies the authorization table to the call ctx carries. The
// refusal is a gRPC status.
func (p Policy) admitCall(ctx context.Context, method string) error {
	creds, ok := peercred.UnixCredentialsFromContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, peercred.ErrCredentialsNotInContext{}.Error())
	}
	if err := p.admitCaller(method, creds, p.boundCaller(ctx)); err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	return nil
}

// boundCaller is the binding of the connection ctx came on: the zero Caller
// when it is unbound or under uid admission.
func (p Policy) boundCaller(ctx context.Context) Caller {
	if p.Identity == nil {
		return Caller{}
	}
	pr, ok := peer.FromContext(ctx)
	if !ok {
		return Caller{}
	}
	bound, _ := callerOf(pr.AuthInfo)
	return bound
}
