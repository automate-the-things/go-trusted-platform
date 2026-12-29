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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"time"

	"google.golang.org/grpc"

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

// listPartBytes is the most JSON one message of a list stream carries. It is
// well under the 4 MiB a gRPC client receives in one message by default.
const listPartBytes = 1 << 20

// sendList sends a list document in parts, or its refusal alone.
func sendList(body []byte, refusal *ipcv1.ServiceRefusal, send func(part []byte, refusal *ipcv1.ServiceRefusal) error) error {
	if refusal != nil {
		return send(nil, refusal)
	}
	for part := range slices.Chunk(body, listPartBytes) {
		if err := send(part, nil); err != nil {
			return err
		}
	}
	return nil
}

// BGPPeers streams the transit speaker's peers.
func (s *Server) BGPPeers(_ *ipcv1.BGPPeersRequest, stream grpc.ServerStreamingServer[ipcv1.BGPPeersResponse]) error {
	send := func(part []byte, refusal *ipcv1.ServiceRefusal) error {
		return stream.Send(&ipcv1.BGPPeersResponse{PeersJson: part, Refusal: refusal})
	}
	speaker := s.loadServices().BGP
	if speaker == nil {
		return send(nil, notHosted(gateway.ServiceTransit))
	}
	body, refusal := encodeResult(speaker.BGPPeers(stream.Context()))
	return sendList(body, refusal, send)
}

// BGPPrefixes streams the prefixes the transit speaker originates.
func (s *Server) BGPPrefixes(_ *ipcv1.BGPPrefixesRequest, stream grpc.ServerStreamingServer[ipcv1.BGPPrefixesResponse]) error {
	send := func(part []byte, refusal *ipcv1.ServiceRefusal) error {
		return stream.Send(&ipcv1.BGPPrefixesResponse{PathsJson: part, Refusal: refusal})
	}
	speaker := s.loadServices().BGP
	if speaker == nil {
		return send(nil, notHosted(gateway.ServiceTransit))
	}
	body, refusal := encodeResult(speaker.BGPPrefixes(stream.Context()))
	return sendList(body, refusal, send)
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

// maxListBytes is the most JSON platformd takes in one list. The parts of a
// stream are each within gRPC's message limit but their number is the routing
// process's choice, and that process parses input from the network.
const maxListBytes = 32 << 20

// maxListEntries is the most entries platformd builds from one list. A few
// bytes of JSON make an entry that takes hundreds in memory, so maxListBytes
// alone lets a hostile list grow a hundredfold. The routing process writes
// every field of a peer and of a prefix, which takes over 256 bytes even when
// all are empty: a list of its own reaches maxListBytes first, so this limit
// refuses no routing table that maxListBytes lets through.
const maxListEntries = maxListBytes / 256

// decodeList rebuilds a list's refusal, or decodes its JSON one entry at a
// time. A list of more than maxListEntries ends with *ErrListTooLarge before
// the next entry is built.
func decodeList[T any](body []byte, refusal *ipcv1.ServiceRefusal, document string) ([]T, error) {
	if err := errorForRefusal(refusal); err != nil {
		return nil, err
	}
	malformed := func(err error) ([]T, error) {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, &ErrDocument{Document: document, Cause: err}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	start, err := dec.Token()
	if err != nil {
		return malformed(err)
	}
	var list []T
	switch start {
	case nil:
	case json.Delim('['):
		list = []T{}
		for dec.More() {
			if len(list) == maxListEntries {
				return nil, &ErrListTooLarge{Limit: maxListEntries, Entries: true}
			}
			var entry T
			if err := dec.Decode(&entry); err != nil {
				return malformed(err)
			}
			list = append(list, entry)
		}
		if _, err := dec.Token(); err != nil {
			return malformed(err)
		}
	default:
		return malformed(errNotAList)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return malformed(errors.Join(errTrailingData, err))
	}
	return list, nil
}

// receiveList joins the parts of a list stream up to its end, or returns the
// refusal it carries. A stream that carries more than maxListBytes ends with
// *ErrListTooLarge.
func receiveList[M any](stream grpc.ServerStreamingClient[M], part func(*M) ([]byte, *ipcv1.ServiceRefusal)) ([]byte, *ipcv1.ServiceRefusal, error) {
	var body []byte
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return body, nil, nil
		}
		if err != nil {
			return nil, nil, err
		}
		next, refusal := part(msg)
		if refusal != nil {
			return nil, refusal, nil
		}
		if len(next) > maxListBytes-len(body) {
			return nil, nil, &ErrListTooLarge{Limit: maxListBytes}
		}
		body = append(body, next...)
	}
}

// listError is the failure of a list stream. A child that sends too much did
// answer, so only the other failures make it unreachable.
func (c *Client) listError(err error) error {
	var tooLarge *ErrListTooLarge
	if errors.As(err, &tooLarge) {
		return tooLarge
	}
	return c.unreachable(gateway.ServiceTransit, err)
}

// BGPPeers returns the transit speaker's peers.
func (c *Client) BGPPeers(ctx context.Context) ([]bgp.PeerInfo, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := c.services.BGPPeers(ctx, &ipcv1.BGPPeersRequest{})
	if err != nil {
		return nil, c.unreachable(gateway.ServiceTransit, err)
	}
	body, refusal, err := receiveList(stream, func(m *ipcv1.BGPPeersResponse) ([]byte, *ipcv1.ServiceRefusal) {
		return m.GetPeersJson(), m.GetRefusal()
	})
	if err != nil {
		return nil, c.listError(err)
	}
	return decodeList[bgp.PeerInfo](body, refusal, "BGP peers")
}

// BGPPrefixes returns the prefixes the transit speaker originates.
func (c *Client) BGPPrefixes(ctx context.Context) ([]bgp.Path, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := c.services.BGPPrefixes(ctx, &ipcv1.BGPPrefixesRequest{})
	if err != nil {
		return nil, c.unreachable(gateway.ServiceTransit, err)
	}
	body, refusal, err := receiveList(stream, func(m *ipcv1.BGPPrefixesResponse) ([]byte, *ipcv1.ServiceRefusal) {
		return m.GetPathsJson(), m.GetRefusal()
	})
	if err != nil {
		return nil, c.listError(err)
	}
	return decodeList[bgp.Path](body, refusal, "BGP prefixes")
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

// The longest platformd waits for gatewayd on one BGP call. A caller's
// earlier deadline ends the wait sooner.
const (
	routingCallTimeout   = 10 * time.Second
	configurationTimeout = 2 * time.Second
)

// RoutingClient is platformd's BGP backend: every call goes to the routing
// child. A gateway without a bgp: section launches no routing child, so its
// socket does not answer; the supervisor, which runs whatever sections are
// enabled, is asked then, which tells "not configured" from "unreachable".
type RoutingClient struct {
	routing       BGP
	routingSocket string
	configuration BGP
	callTimeout   time.Duration
	configTimeout time.Duration
}

// NewRoutingClient returns the BGP backend over the clients of the routing
// child and the supervisor.
func NewRoutingClient(routing, supervisor *Client) *RoutingClient {
	return &RoutingClient{
		routing:       routing,
		routingSocket: routing.path,
		configuration: supervisor,
		callTimeout:   routingCallTimeout,
		configTimeout: configurationTimeout,
	}
}

// ask runs one call on the routing child within the call timeout. The error
// of a child that is unreachable, or does not answer in time, is replaced
// with *gateway.ErrBGPNotConfigured when the supervisor says so.
func (r *RoutingClient) ask(ctx context.Context, call func(ctx context.Context) error) error {
	callCtx, cancel := context.WithTimeout(ctx, r.callTimeout)
	defer cancel()
	deadline, _ := callCtx.Deadline()
	err := call(callCtx)
	var remote *ErrRemoteService
	if errors.As(err, &remote) && !time.Now().Before(deadline) {
		// The child gave up on the deadline it was sent, and its refusal
		// can arrive before callCtx's own timer has run.
		err = &ErrServiceUnreachable{Socket: r.routingSocket, Service: gateway.ServiceTransit, Cause: err}
	}
	var unreachable *ErrServiceUnreachable
	if !errors.As(err, &unreachable) {
		return err
	}
	configCtx, cancelConfig := context.WithTimeout(ctx, r.configTimeout)
	defer cancelConfig()
	_, configErr := r.configuration.BGPStatus(configCtx)
	var notConfigured *gateway.ErrBGPNotConfigured
	if errors.As(configErr, &notConfigured) {
		return notConfigured
	}
	return err
}

// BGPStatus implements BGP.
func (r *RoutingClient) BGPStatus(ctx context.Context) (out bgp.SpeakerStatus, err error) {
	err = r.ask(ctx, func(ctx context.Context) (err error) {
		out, err = r.routing.BGPStatus(ctx)
		return err
	})
	return out, err
}

// BGPPeers implements BGP.
func (r *RoutingClient) BGPPeers(ctx context.Context) (out []bgp.PeerInfo, err error) {
	err = r.ask(ctx, func(ctx context.Context) (err error) {
		out, err = r.routing.BGPPeers(ctx)
		return err
	})
	return out, err
}

// BGPPrefixes implements BGP.
func (r *RoutingClient) BGPPrefixes(ctx context.Context) (out []bgp.Path, err error) {
	err = r.ask(ctx, func(ctx context.Context) (err error) {
		out, err = r.routing.BGPPrefixes(ctx)
		return err
	})
	return out, err
}

// BGPAnnounce implements BGP.
func (r *RoutingClient) BGPAnnounce(ctx context.Context, prefix netip.Prefix, nextHop netip.Addr) error {
	return r.ask(ctx, func(ctx context.Context) error {
		return r.routing.BGPAnnounce(ctx, prefix, nextHop)
	})
}

// BGPWithdraw implements BGP.
func (r *RoutingClient) BGPWithdraw(ctx context.Context, prefix netip.Prefix) error {
	return r.ask(ctx, func(ctx context.Context) error {
		return r.routing.BGPWithdraw(ctx, prefix)
	})
}
