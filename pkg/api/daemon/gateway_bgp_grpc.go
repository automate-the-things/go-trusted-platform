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
	"net/netip"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const (
	// reasonBGPSpeakerStopped is the ErrorInfo reason of a BGP verb refused
	// because the gateway's speaker is configured and not running.
	reasonBGPSpeakerStopped = "BGP_SPEAKER_STOPPED"
	// reasonBGPRoutingUnreachable is the ErrorInfo reason of a BGP verb the
	// gateway's routing process did not answer.
	reasonBGPRoutingUnreachable = "BGP_ROUTING_UNREACHABLE"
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
// anycast service owns is FailedPrecondition. operation names the failed verb
// in every other error.
func bgpErrToGRPC(operation string, err error) error {
	var notConfigured *gateway.ErrBGPNotConfigured
	var stopped *gateway.ErrBGPSpeakerStopped
	var notActive *gateway.ErrServiceNotActive
	var reserved *gateway.ErrBGPPrefixReserved
	switch {
	case errors.As(err, &notConfigured):
		return errBGPNotConfigured()
	case errors.As(err, &stopped):
		return bgpUnavailable(reasonBGPSpeakerStopped, stopped.Error())
	case errors.As(err, &notActive):
		// *ipc.ErrServiceUnreachable reads as the transit service not active.
		return bgpUnavailable(reasonBGPRoutingUnreachable, "the gateway's routing process did not answer: "+err.Error())
	case errors.As(err, &reserved):
		return status.Error(codes.FailedPrecondition, reserved.Error())
	case errors.Is(err, bgp.ErrInvalidPrefix):
		return status.Error(codes.InvalidArgument, err.Error())
	default:
		return status.Errorf(codes.Internal, "failed to %s: %v", operation, err)
	}
}

// bgpUnavailable is codes.Unavailable carrying reason as its ErrorInfo.
func bgpUnavailable(reason, message string) error {
	st := status.New(codes.Unavailable, message)
	detailed, err := st.WithDetails(&errdetails.ErrorInfo{
		Reason:   reason,
		Domain:   response.ErrorInfoDomain,
		Metadata: map[string]string{"service": "gateway"},
	})
	if err != nil {
		return st.Err()
	}
	return detailed.Err()
}

// GetBGPStatus returns the current status of the BGP speaker.
func (s *GatewayService) GetBGPStatus(ctx context.Context, _ *platformv1.GetBGPStatusRequest) (*platformv1.GetBGPStatusResponse, error) {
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
