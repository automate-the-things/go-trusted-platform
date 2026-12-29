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

package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// GatewayBGPInterface is the gateway's routing service as the BGP verbs use
// it. In production it is *ipc.RoutingClient, which reaches gatewayd's
// routing process over live IPC; platformd runs no speaker of its own.
type GatewayBGPInterface interface {
	BGPStatus(ctx context.Context) (bgp.SpeakerStatus, error)
	BGPPeers(ctx context.Context) ([]bgp.PeerInfo, error)
	BGPPrefixes(ctx context.Context) ([]bgp.Path, error)
	BGPAnnounce(ctx context.Context, prefix netip.Prefix, nextHop netip.Addr) error
	BGPWithdraw(ctx context.Context, prefix netip.Prefix) error
}

// WithBGP sets the routing service the BGP verbs answer from.
func WithBGP(backend GatewayBGPInterface) GatewayServiceOption {
	return func(s *GatewayService) {
		s.bgp = backend
	}
}

// errBGPNotConfigured answers a BGP verb on a gateway without BGP.
func errBGPNotConfigured() error {
	return serviceNotConfigured("gateway", "BGP speaker not configured on this node")
}

// requireBGP refuses when no routing service is wired.
func (s *GatewayService) requireBGP() error {
	if s.bgp == nil {
		return errBGPNotConfigured()
	}
	return nil
}

// bgpErrToGRPC maps a routing service error to its gRPC status. A gateway
// without BGP, a stopped speaker and a routing process that did not answer
// are all Unavailable, told apart by the ErrorInfo reason; a prefix the
// anycast service owns is FailedPrecondition, and a list longer than platformd
// takes is ResourceExhausted. operation names the failed verb
// in every other error.
func bgpErrToGRPC(operation string, err error) error {
	var notConfigured *gateway.ErrBGPNotConfigured
	var stopped *gateway.ErrBGPSpeakerStopped
	var notActive *gateway.ErrServiceNotActive
	var reserved *gateway.ErrBGPPrefixReserved
	var tooLarge *ipc.ErrListTooLarge
	switch {
	case errors.As(err, &notConfigured):
		return errBGPNotConfigured()
	case errors.As(err, &stopped):
		return bgpUnavailable(stopped.Error(), &errdetails.ErrorInfo{
			Reason:   response.ReasonBGPSpeakerStopped,
			Domain:   response.ErrorInfoDomain,
			Metadata: map[string]string{"service": "gateway"},
		})
	case errors.As(err, &notActive):
		// *ipc.ErrServiceUnreachable reads as the transit service not active.
		return bgpUnavailable("the gateway's routing process did not answer: "+err.Error(), &errdetails.ErrorInfo{
			Reason:   response.ReasonBGPRoutingUnreachable,
			Domain:   response.ErrorInfoDomain,
			Metadata: map[string]string{"service": "gateway"},
		})
	case errors.As(err, &tooLarge):
		return status.Error(codes.ResourceExhausted, tooLarge.Error())
	case errors.As(err, &reserved):
		return status.Error(codes.FailedPrecondition, reserved.Error())
	case errors.Is(err, bgp.ErrInvalidPrefix):
		return status.Error(codes.InvalidArgument, err.Error())
	default:
		return status.Errorf(codes.Internal, "failed to %s: %v", operation, err)
	}
}

// bgpUnavailable is codes.Unavailable carrying info as its detail.
func bgpUnavailable(message string, info *errdetails.ErrorInfo) error {
	st := status.New(codes.Unavailable, message)
	detailed, err := st.WithDetails(info)
	if err != nil {
		return st.Err()
	}
	return detailed.Err()
}

// WithGatewaySystemTenant names the system tenant, the only tenant whose
// administrators may use the BGP verbs.
func WithGatewaySystemTenant(tenantID string) GatewayServiceOption {
	return func(s *GatewayService) {
		s.systemTenantID = tenantID
	}
}

// WithGatewayCertificateUsers sets the IAM client that resolves the stored
// user, and so the roles, of a caller that presents a client certificate.
// Without it no certificate caller may use the BGP verbs.
func WithGatewayCertificateUsers(iam quicbaassdk.IAMClient) GatewayServiceOption {
	return func(s *GatewayService) {
		s.certificateUsers = iam
	}
}

// WithGatewayPermissions sets the IAM policy enforcement point that decides
// whether the stored user of a client certificate may use a BGP verb. Without
// it no certificate caller may, unless WithGatewayEmbeddedIAM says that the IAM
// has no such point.
func WithGatewayPermissions(pep quicbaassdk.IAMPEPClient) GatewayServiceOption {
	return func(s *GatewayService) {
		s.permissions = pep
	}
}

// WithGatewayEmbeddedIAM states that the IAM is the embedded quicbaas SDK,
// which has no policy enforcement point (ErrEmbeddedPEPUnavailable) and so no
// policy that could deny a verb: the stored admin role of the system tenant
// alone admits the holder of a client certificate.
func WithGatewayEmbeddedIAM() GatewayServiceOption {
	return func(s *GatewayService) {
		s.embeddedIAM = true
	}
}

// gatewayPermissionOption chooses, by the configuration alone, what decides
// whether a certificate holder with the admin role may use a BGP verb: the
// stored role itself on the embedded IAM, pep on every other. A pep that is
// missing or fails never turns into the embedded rule.
func gatewayPermissionOption(config *Config, pep quicbaassdk.IAMPEPClient) GatewayServiceOption {
	if config.quicbaasEmbedded() {
		return WithGatewayEmbeddedIAM()
	}
	return WithGatewayPermissions(pep)
}

// The IAM permission of a BGP verb: sdn:read for the ones that answer from the
// speaker, sdn:write for the ones that change its routes.
const (
	bgpResource    = "sdn"
	bgpActionRead  = "read"
	bgpActionWrite = "write"
)

// authorizeBGP refuses every caller but the platform's operator, whichever
// listener it came in on: the routes belong to the whole deployment, not to a
// tenant. A token caller and the holder of a client certificate both need the
// admin role in the system tenant. A token names its roles. A certificate
// carries none, so its holder has those of its stored IAM user
// (certificateHolderIsAdmin), and a holder that maps to no single active user
// is refused. No listener asks IAM about that user, only about the certificate,
// so the user also needs action on bgpResource from the policy enforcement
// point, where the IAM has one (certificateHolderMay). A caller with neither
// is admitted on its Unix peer credentials alone (admitUnboundCaller).
func (s *GatewayService) authorizeBGP(ctx context.Context, method, action string) error {
	if err := authorizeSystemCaller(ctx, s.systemTenantID, method); err != nil {
		return err
	}
	var admin bool
	if subject, fromEmail, isCertificate := certificateCaller(ctx); isCertificate {
		if subject == "" {
			// Neither an email SAN nor a common name: it names no user.
			return status.Error(codes.PermissionDenied, ErrCertificateUserNotResolved{}.Error())
		}
		user, ok := lookupCertificateUser(ctx, s.certificateUsers, s.systemTenantID, certificateUserMatcher(subject, fromEmail))
		if !ok {
			return status.Error(codes.PermissionDenied, ErrCertificateUserNotResolved{}.Error())
		}
		admin = s.certificateHolderIsAdmin(ctx, user)
		if admin && !s.certificateHolderMay(ctx, user, action) {
			return status.Errorf(codes.PermissionDenied, "%s needs %s:%s in the system tenant", method, bgpResource, action)
		}
	} else if _, isToken, tenantKnown := tokenCaller(ctx); isToken {
		// A token whose tenant was not verified has no roles here, also when
		// it came in over the Unix socket.
		admin = tenantKnown && slices.Contains(tokenCallerRoles(ctx), common.ROLE_ADMIN)
	} else if _, bound := callerTenant(ctx); !bound {
		return nil
	}
	if !admin {
		return status.Errorf(codes.PermissionDenied, "%s needs the %s role in the system tenant", method, common.ROLE_ADMIN)
	}
	return nil
}

// certificateHolderIsAdmin reports whether user, the stored user of a client
// certificate, holds the admin role of the system tenant. The IAM store keeps
// role IDs on a user, never names, so the role is resolved to its ID first. A
// role that cannot be resolved is a refusal, and its cause is logged only.
func (s *GatewayService) certificateHolderIsAdmin(ctx context.Context, user *sdkiam.User) bool {
	lookupCtx, cancel := context.WithTimeout(ctx, iamRequestTimeout)
	defer cancel()
	adminID, err := restiam.ResolveRoleID(lookupCtx, s.certificateUsers.Role(), s.systemTenantID, common.ROLE_ADMIN)
	if err != nil || adminID == "" {
		slog.Warn("certificate caller refused: the admin role could not be resolved",
			"tenant", s.systemTenantID, "user_id", user.ID, "error", err)
		return false
	}
	return slices.Contains(user.Roles, adminID)
}

// certificateHolderMay reports whether IAM lets user, the stored user of a
// client certificate who holds the admin role, take action on bgpResource in
// the system tenant. The embedded IAM has nothing to ask beyond that role: the
// permissions its store seeds on the role name none of bgpResource, so they
// cannot be required either. Any other IAM is asked, and a check that was not
// decided, also for want of a policy enforcement point, is a refusal whose
// cause is logged only.
func (s *GatewayService) certificateHolderMay(ctx context.Context, user *sdkiam.User, action string) bool {
	if s.embeddedIAM {
		return true
	}
	allowed, err := checkPrincipalPermission(ctx, s.permissions, &tokenPrincipal{
		Subject:    user.ID,
		TenantID:   s.systemTenantID,
		Roles:      user.Roles,
		Groups:     user.Groups,
		Attributes: certificateUserAttributes(user),
	}, bgpResource, action)
	if err != nil {
		slog.Warn("certificate caller refused: its permission was not decided",
			"tenant", s.systemTenantID, "user_id", user.ID, "permission", bgpResource+":"+action, "error", err)
		return false
	}
	return allowed
}

// tokenCallerRoles are the roles of the platform token tokenCaller classified.
func tokenCallerRoles(ctx context.Context) []string {
	if authCtx, ok := grpcapi.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.Roles
	}
	if authCtx, ok := quic.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.Roles
	}
	if authCtx, ok := mcp.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.Roles
	}
	if authCtx, ok := webiam.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.Roles
	}
	if session, ok := webiam.GetSessionFromContext(ctx); ok && session != nil {
		return session.Roles()
	}
	return nil
}

// GetBGPStatus returns the current status of the BGP speaker.
func (s *GatewayService) GetBGPStatus(ctx context.Context, _ *platformv1.GetBGPStatusRequest) (*platformv1.GetBGPStatusResponse, error) {
	if err := s.authorizeBGP(ctx, "GetBGPStatus", bgpActionRead); err != nil {
		return nil, err
	}
	if err := s.requireBGP(); err != nil {
		return nil, err
	}
	bgpStatus, err := s.bgp.BGPStatus(ctx)
	if err != nil {
		return nil, bgpErrToGRPC("get BGP status", err)
	}
	return &platformv1.GetBGPStatusResponse{
		Status: &platformv1.BGPStatus{
			LocalAsn:          bgpStatus.ASN,
			RouterId:          bgpStatus.RouterID.String(),
			PeerCount:         uint32(bgpStatus.PeerCount),
			EstablishedPeers:  uint32(bgpStatus.EstablishedPeers),
			PrefixesAnnounced: bgpStatus.TotalPrefixes,
			Running:           bgpStatus.Running,
		},
	}, nil
}

// ListBGPPeers returns all configured BGP peers.
func (s *GatewayService) ListBGPPeers(ctx context.Context, _ *platformv1.ListBGPPeersRequest) (*platformv1.ListBGPPeersResponse, error) {
	if err := s.authorizeBGP(ctx, "ListBGPPeers", bgpActionRead); err != nil {
		return nil, err
	}
	if err := s.requireBGP(); err != nil {
		return nil, err
	}
	peers, err := s.bgp.BGPPeers(ctx)
	if err != nil {
		return nil, bgpErrToGRPC("list BGP peers", err)
	}
	result := make([]*platformv1.BGPPeer, 0, len(peers))
	for i := range peers {
		result = append(result, peerInfoToProto(&peers[i]))
	}
	return &platformv1.ListBGPPeersResponse{Peers: result}, nil
}

// AnnouncePrefix announces a prefix via BGP.
func (s *GatewayService) AnnouncePrefix(ctx context.Context, req *platformv1.AnnouncePrefixRequest) (*platformv1.AnnouncePrefixResponse, error) {
	if err := s.authorizeBGP(ctx, "AnnouncePrefix", bgpActionWrite); err != nil {
		return nil, err
	}
	prefix, err := parseBGPPrefix(req.GetPrefix())
	if err != nil {
		return nil, err
	}
	var nextHop netip.Addr
	if req.GetNextHop() != "" {
		nextHop, err = netip.ParseAddr(req.GetNextHop())
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid next_hop: %v", err)
		}
	}
	if err := s.requireBGP(); err != nil {
		return nil, err
	}
	if err := s.bgp.BGPAnnounce(ctx, prefix, nextHop); err != nil {
		return nil, bgpErrToGRPC("announce prefix", err)
	}
	return &platformv1.AnnouncePrefixResponse{
		Status: &platformv1.Status{Success: true, Message: "prefix announced successfully"},
	}, nil
}

// WithdrawPrefix withdraws a previously announced prefix.
func (s *GatewayService) WithdrawPrefix(ctx context.Context, req *platformv1.WithdrawPrefixRequest) (*platformv1.WithdrawPrefixResponse, error) {
	if err := s.authorizeBGP(ctx, "WithdrawPrefix", bgpActionWrite); err != nil {
		return nil, err
	}
	prefix, err := parseBGPPrefix(req.GetPrefix())
	if err != nil {
		return nil, err
	}
	if err := s.requireBGP(); err != nil {
		return nil, err
	}
	if err := s.bgp.BGPWithdraw(ctx, prefix); err != nil {
		return nil, bgpErrToGRPC("withdraw prefix", err)
	}
	return &platformv1.WithdrawPrefixResponse{
		Status: &platformv1.Status{Success: true, Message: "prefix withdrawn successfully"},
	}, nil
}

// ListAnnouncedPrefixes returns every prefix the gateway's speaker
// originates.
func (s *GatewayService) ListAnnouncedPrefixes(ctx context.Context, _ *platformv1.ListAnnouncedPrefixesRequest) (*platformv1.ListAnnouncedPrefixesResponse, error) {
	if err := s.authorizeBGP(ctx, "ListAnnouncedPrefixes", bgpActionRead); err != nil {
		return nil, err
	}
	if err := s.requireBGP(); err != nil {
		return nil, err
	}
	paths, err := s.bgp.BGPPrefixes(ctx)
	if err != nil {
		return nil, bgpErrToGRPC("list announced prefixes", err)
	}
	result := make([]*platformv1.AnnouncedPrefix, 0, len(paths))
	for i := range paths {
		result = append(result, pathToAnnouncedPrefix(&paths[i]))
	}
	return &platformv1.ListAnnouncedPrefixesResponse{Prefixes: result}, nil
}

// parseBGPPrefix parses the prefix of an announce or withdraw request.
func parseBGPPrefix(value string) (netip.Prefix, error) {
	if value == "" {
		return netip.Prefix{}, status.Error(codes.InvalidArgument, "prefix is required")
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, status.Errorf(codes.InvalidArgument, "invalid prefix: %v", err)
	}
	return prefix, nil
}
