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

package gateway

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
)

// unicastFamilies are the address families the BGP verbs announce, withdraw
// and list.
var unicastFamilies = []bgp.AddressFamily{bgp.AFamilyIPv4Unicast, bgp.AFamilyIPv6Unicast}

// runningSpeaker returns the transit speaker the BGP verbs act on. Its
// refusals are three different answers: no bgp: section is
// *ErrBGPNotConfigured, a section whose speaker another process runs is
// *ErrServiceNotActive, and a speaker this process hosts that is not running
// is *ErrBGPSpeakerStopped.
func (g *Gateway) runningSpeaker() (*bgp.Speaker, error) {
	if g.config.BGP == nil {
		return nil, &ErrBGPNotConfigured{}
	}
	g.mu.RLock()
	handler, hosted := g.serviceHandlers[ServiceTransit]
	g.mu.RUnlock()
	if !g.config.Hosts(ServiceTransit) || g.supervisedHandler(ServiceTransit) {
		return nil, &ErrServiceNotActive{Service: ServiceTransit}
	}
	if speaker, ok := g.BGPSpeaker(); ok && speaker.IsStarted() {
		return speaker, nil
	}
	stopped := &ErrBGPSpeakerStopped{}
	if hosted {
		if err := handler.Health(); err != nil {
			stopped.Reason = err.Error()
		}
	}
	return nil, stopped
}

// speakerError reports a speaker that stopped under a call as stopped, and
// returns every other error as it is.
func speakerError(err error) error {
	if errors.Is(err, bgp.ErrSpeakerNotStarted) {
		return &ErrBGPSpeakerStopped{}
	}
	return err
}

// checkAnycastOwner refuses prefix when conflicts says it conflicts with the
// configured anycast prefix, whose only originator is the anycast service. An
// anycast section that does not parse refuses every prefix.
func (g *Gateway) checkAnycastOwner(prefix netip.Prefix, conflicts func(prefix, anycast netip.Prefix) bool) error {
	if g.config.Anycast == nil {
		return nil
	}
	owned, err := netip.ParsePrefix(g.config.Anycast.Prefix)
	if err != nil {
		return &ErrAnycastConfigInvalid{Reason: fmt.Sprintf("prefix %q: %v", g.config.Anycast.Prefix, err)}
	}
	owned = owned.Masked()
	if conflicts(prefix.Masked(), owned) {
		return &ErrBGPPrefixReserved{Prefix: prefix.String(), Anycast: owned.String()}
	}
	return nil
}

// comparePrefix orders prefixes by address, then by length.
func comparePrefix(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// BGPStatus returns the transit speaker's identity and session counts.
func (g *Gateway) BGPStatus(ctx context.Context) (bgp.SpeakerStatus, error) {
	speaker, err := g.runningSpeaker()
	if err != nil {
		return bgp.SpeakerStatus{}, err
	}
	info, err := speaker.GetServerInfo(ctx)
	if err != nil {
		return bgp.SpeakerStatus{}, speakerError(err)
	}
	prefixes, err := g.BGPPrefixes(ctx)
	if err != nil {
		return bgp.SpeakerStatus{}, err
	}
	out := bgp.SpeakerStatus{
		RouterID:         info.RouterID,
		ASN:              info.ASN,
		Running:          true,
		PeerCount:        info.PeerCount,
		EstablishedPeers: info.EstablishedCount,
	}
	for i := range prefixes {
		if prefixes[i].Family == bgp.AFamilyIPv6Unicast {
			out.IPv6Prefixes++
		} else {
			out.IPv4Prefixes++
		}
		out.TotalPrefixes++
	}
	return out, nil
}

// BGPPeers returns every peer the transit speaker holds, ordered by address
// so a caller can page through repeated reads.
func (g *Gateway) BGPPeers(ctx context.Context) ([]bgp.PeerInfo, error) {
	speaker, err := g.runningSpeaker()
	if err != nil {
		return nil, err
	}
	peers, err := speaker.ListPeers(ctx)
	if err != nil {
		return nil, speakerError(err)
	}
	out := make([]bgp.PeerInfo, 0, len(peers))
	for _, peer := range peers {
		if peer != nil {
			out = append(out, *peer)
		}
	}
	slices.SortStableFunc(out, func(a, b bgp.PeerInfo) int { return a.Address.Compare(b.Address) })
	return out, nil
}

// BGPPrefixes returns the IPv4 and IPv6 prefixes the transit speaker
// originates: the paths of its RIB that no peer sent. They are ordered by
// family, IPv4 first, then prefix and next hop, so a caller can page through
// repeated reads.
func (g *Gateway) BGPPrefixes(ctx context.Context) ([]bgp.Path, error) {
	speaker, err := g.runningSpeaker()
	if err != nil {
		return nil, err
	}
	out := []bgp.Path{}
	for _, family := range unicastFamilies {
		paths, err := speaker.GetRIB(ctx, family, bgp.RIBLocal)
		if err != nil {
			return nil, speakerError(err)
		}
		first := len(out)
		for _, path := range paths {
			if path != nil && !path.SourceID.IsValid() {
				out = append(out, *path)
			}
		}
		slices.SortStableFunc(out[first:], func(a, b bgp.Path) int {
			return cmp.Or(comparePrefix(a.Prefix, b.Prefix), a.NextHop.Compare(b.NextHop))
		})
	}
	return out, nil
}

// BGPAnnounce originates prefix from the transit speaker. An invalid next hop
// announces it with the speaker's own. A prefix that overlaps the anycast
// prefix is *ErrBGPPrefixReserved: an equal, covering or more specific route
// would keep it in BGP while its owner withdraws it.
func (g *Gateway) BGPAnnounce(ctx context.Context, prefix netip.Prefix, nextHop netip.Addr) error {
	if !prefix.IsValid() {
		return bgp.ErrInvalidPrefix
	}
	speaker, err := g.runningSpeaker()
	if err != nil {
		return err
	}
	if err := g.checkAnycastOwner(prefix, netip.Prefix.Overlaps); err != nil {
		return err
	}
	return speakerError(speaker.AddPath(ctx, unicastPath(prefix, nextHop)))
}

// BGPWithdraw withdraws a prefix the transit speaker originates. The anycast
// prefix is *ErrBGPPrefixReserved: only its owner withdraws it.
func (g *Gateway) BGPWithdraw(ctx context.Context, prefix netip.Prefix) error {
	if !prefix.IsValid() {
		return bgp.ErrInvalidPrefix
	}
	speaker, err := g.runningSpeaker()
	if err != nil {
		return err
	}
	same := func(a, b netip.Prefix) bool { return a == b }
	if err := g.checkAnycastOwner(prefix, same); err != nil {
		return err
	}
	return speakerError(speaker.DeletePath(ctx, unicastPath(prefix, netip.Addr{})))
}

// unicastPath is the IGP-origin path to prefix. An invalid next hop becomes
// the family's unspecified address, which the speaker rewrites to its own on
// export.
func unicastPath(prefix netip.Prefix, nextHop netip.Addr) *bgp.Path {
	family, unspecified := bgp.AFamilyIPv4Unicast, netip.IPv4Unspecified()
	if prefix.Addr().Is6() {
		family, unspecified = bgp.AFamilyIPv6Unicast, netip.IPv6Unspecified()
	}
	if !nextHop.IsValid() {
		nextHop = unspecified
	}
	return &bgp.Path{Family: family, Prefix: prefix.Masked(), NextHop: nextHop, Origin: bgp.OriginIGP}
}
