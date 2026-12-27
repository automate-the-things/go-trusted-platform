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
	"errors"
	"net/netip"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
)

// BGPStatus returns the transit speaker's status.
func (s *Server) BGPStatus(ctx context.Context, _ *ipcv1.BGPStatusRequest) (*ipcv1.BGPStatusResponse, error) {
	speaker := s.loadServices().BGP
	if speaker == nil {
		return &ipcv1.BGPStatusResponse{Refusal: notHosted(gateway.ServiceTransit)}, nil
	}
	body, refusal := encodeResult(speaker.BGPStatus(ctx))
	return &ipcv1.BGPStatusResponse{StatusJson: body, Refusal: refusal}, nil
}

// BGPPeers returns the transit speaker's peers.
func (s *Server) BGPPeers(ctx context.Context, _ *ipcv1.BGPPeersRequest) (*ipcv1.BGPPeersResponse, error) {
	speaker := s.loadServices().BGP
	if speaker == nil {
		return &ipcv1.BGPPeersResponse{Refusal: notHosted(gateway.ServiceTransit)}, nil
	}
	body, refusal := encodeResult(speaker.BGPPeers(ctx))
	return &ipcv1.BGPPeersResponse{PeersJson: body, Refusal: refusal}, nil
}

// BGPPrefixes returns the prefixes the transit speaker originates.
func (s *Server) BGPPrefixes(ctx context.Context, _ *ipcv1.BGPPrefixesRequest) (*ipcv1.BGPPrefixesResponse, error) {
	speaker := s.loadServices().BGP
	if speaker == nil {
		return &ipcv1.BGPPrefixesResponse{Refusal: notHosted(gateway.ServiceTransit)}, nil
	}
	body, refusal := encodeResult(speaker.BGPPrefixes(ctx))
	return &ipcv1.BGPPrefixesResponse{PathsJson: body, Refusal: refusal}, nil
}

// BGPAnnounce originates a prefix from the transit speaker.
func (s *Server) BGPAnnounce(ctx context.Context, req *ipcv1.BGPAnnounceRequest) (*ipcv1.BGPAnnounceResponse, error) {
	speaker := s.loadServices().BGP
	if speaker == nil {
		return &ipcv1.BGPAnnounceResponse{Refusal: notHosted(gateway.ServiceTransit)}, nil
	}
	prefix, err := netip.ParsePrefix(req.GetPrefix())
	if err != nil {
		return &ipcv1.BGPAnnounceResponse{Refusal: refusalFor(bgp.ErrInvalidPrefix)}, nil
	}
	var nextHop netip.Addr
	if req.GetNextHop() != "" {
		if nextHop, err = netip.ParseAddr(req.GetNextHop()); err != nil {
			return &ipcv1.BGPAnnounceResponse{Refusal: refusalFor(&ErrDocument{Document: "BGP next hop", Cause: err})}, nil
		}
	}
	return &ipcv1.BGPAnnounceResponse{Refusal: refusalFor(speaker.BGPAnnounce(ctx, prefix, nextHop))}, nil
}

// BGPWithdraw withdraws a prefix the transit speaker originates.
func (s *Server) BGPWithdraw(ctx context.Context, req *ipcv1.BGPWithdrawRequest) (*ipcv1.BGPWithdrawResponse, error) {
	speaker := s.loadServices().BGP
	if speaker == nil {
		return &ipcv1.BGPWithdrawResponse{Refusal: notHosted(gateway.ServiceTransit)}, nil
	}
	prefix, err := netip.ParsePrefix(req.GetPrefix())
	if err != nil {
		return &ipcv1.BGPWithdrawResponse{Refusal: refusalFor(bgp.ErrInvalidPrefix)}, nil
	}
	return &ipcv1.BGPWithdrawResponse{Refusal: refusalFor(speaker.BGPWithdraw(ctx, prefix))}, nil
}

// BGPStatus returns the transit speaker's status.
func (c *Client) BGPStatus(ctx context.Context) (bgp.SpeakerStatus, error) {
	resp, err := c.services.BGPStatus(ctx, &ipcv1.BGPStatusRequest{})
	if err != nil {
		return bgp.SpeakerStatus{}, c.unreachable(gateway.ServiceTransit, err)
	}
	return decodeResult[bgp.SpeakerStatus](resp.GetStatusJson(), resp.GetRefusal(), "BGP status")
}

// BGPPeers returns the transit speaker's peers.
func (c *Client) BGPPeers(ctx context.Context) ([]bgp.PeerInfo, error) {
	resp, err := c.services.BGPPeers(ctx, &ipcv1.BGPPeersRequest{})
	if err != nil {
		return nil, c.unreachable(gateway.ServiceTransit, err)
	}
	return decodeResult[[]bgp.PeerInfo](resp.GetPeersJson(), resp.GetRefusal(), "BGP peers")
}

// BGPPrefixes returns the prefixes the transit speaker originates.
func (c *Client) BGPPrefixes(ctx context.Context) ([]bgp.Path, error) {
	resp, err := c.services.BGPPrefixes(ctx, &ipcv1.BGPPrefixesRequest{})
	if err != nil {
		return nil, c.unreachable(gateway.ServiceTransit, err)
	}
	return decodeResult[[]bgp.Path](resp.GetPathsJson(), resp.GetRefusal(), "BGP prefixes")
}

// BGPAnnounce originates prefix from the transit speaker; an invalid next hop
// leaves the speaker to announce its own.
func (c *Client) BGPAnnounce(ctx context.Context, prefix netip.Prefix, nextHop netip.Addr) error {
	req := &ipcv1.BGPAnnounceRequest{Prefix: prefix.String()}
	if nextHop.IsValid() {
		req.NextHop = nextHop.String()
	}
	resp, err := c.services.BGPAnnounce(ctx, req)
	if err != nil {
		return c.unreachable(gateway.ServiceTransit, err)
	}
	return errorForRefusal(resp.GetRefusal())
}

// BGPWithdraw withdraws a prefix the transit speaker originates.
func (c *Client) BGPWithdraw(ctx context.Context, prefix netip.Prefix) error {
	resp, err := c.services.BGPWithdraw(ctx, &ipcv1.BGPWithdrawRequest{Prefix: prefix.String()})
	if err != nil {
		return c.unreachable(gateway.ServiceTransit, err)
	}
	return errorForRefusal(resp.GetRefusal())
}

// RoutingClient is platformd's BGP backend: every call goes to the routing
// child. A gateway without a bgp: section launches no routing child, so its
// socket does not answer; the datapath child holds the same configuration
// and is asked then, which tells "not configured" from "unreachable".
type RoutingClient struct {
	routing  BGP
	datapath BGP
}

// NewRoutingClient returns the BGP backend over the two children's clients.
func NewRoutingClient(routing, datapath *Client) *RoutingClient {
	return &RoutingClient{routing: routing, datapath: datapath}
}

// explain replaces the error of an unreachable routing child with
// *gateway.ErrBGPNotConfigured when the datapath child says so.
func (r *RoutingClient) explain(ctx context.Context, err error) error {
	var unreachable *ErrServiceUnreachable
	if !errors.As(err, &unreachable) {
		return err
	}
	_, datapathErr := r.datapath.BGPStatus(ctx)
	var notConfigured *gateway.ErrBGPNotConfigured
	if errors.As(datapathErr, &notConfigured) {
		return notConfigured
	}
	return err
}

// BGPStatus implements BGP.
func (r *RoutingClient) BGPStatus(ctx context.Context) (bgp.SpeakerStatus, error) {
	out, err := r.routing.BGPStatus(ctx)
	return out, r.explain(ctx, err)
}

// BGPPeers implements BGP.
func (r *RoutingClient) BGPPeers(ctx context.Context) ([]bgp.PeerInfo, error) {
	out, err := r.routing.BGPPeers(ctx)
	return out, r.explain(ctx, err)
}

// BGPPrefixes implements BGP.
func (r *RoutingClient) BGPPrefixes(ctx context.Context) ([]bgp.Path, error) {
	out, err := r.routing.BGPPrefixes(ctx)
	return out, r.explain(ctx, err)
}

// BGPAnnounce implements BGP.
func (r *RoutingClient) BGPAnnounce(ctx context.Context, prefix netip.Prefix, nextHop netip.Addr) error {
	return r.explain(ctx, r.routing.BGPAnnounce(ctx, prefix, nextHop))
}

// BGPWithdraw implements BGP.
func (r *RoutingClient) BGPWithdraw(ctx context.Context, prefix netip.Prefix) error {
	return r.explain(ctx, r.routing.BGPWithdraw(ctx, prefix))
}
