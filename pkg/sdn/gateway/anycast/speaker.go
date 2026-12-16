package anycast

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
)

// SpeakerPaths is the part of *bgp.Speaker the adapters drive.
type SpeakerPaths interface {
	AddPath(ctx context.Context, path *bgp.Path) error
	DeletePath(ctx context.Context, path *bgp.Path) error
	GetRIB(ctx context.Context, family bgp.AddressFamily, ribType bgp.RIBType) ([]*bgp.Path, error)
}

// SpeakerRouter originates and withdraws through a BGP speaker.
type SpeakerRouter struct {
	Speaker SpeakerPaths
}

// Originate adds the prefix to the speaker's global RIB as an IGP-origin
// path. An invalid next hop is sent as the family's unspecified address,
// which the speaker rewrites to its own on export.
func (r SpeakerRouter) Originate(ctx context.Context, prefix netip.Prefix, nextHop netip.Addr) error {
	p := speakerPath(prefix, nextHop)
	if err := r.Speaker.AddPath(ctx, p); err != nil {
		return fmt.Errorf("anycast: originating %s: %w", prefix, err)
	}
	return nil
}

// Withdraw removes the prefix from the speaker's global RIB.
func (r SpeakerRouter) Withdraw(ctx context.Context, prefix netip.Prefix) error {
	if err := r.Speaker.DeletePath(ctx, speakerPath(prefix, netip.Addr{})); err != nil {
		return fmt.Errorf("anycast: withdrawing %s: %w", prefix, err)
	}
	return nil
}

func speakerPath(prefix netip.Prefix, nextHop netip.Addr) *bgp.Path {
	family := bgp.AFamilyIPv4Unicast
	if prefix.Addr().Is6() {
		family = bgp.AFamilyIPv6Unicast
	}
	if !nextHop.IsValid() {
		nextHop = netip.IPv4Unspecified()
		if family == bgp.AFamilyIPv6Unicast {
			nextHop = netip.IPv6Unspecified()
		}
	}
	return &bgp.Path{Family: family, Prefix: prefix.Masked(), NextHop: nextHop, Origin: bgp.OriginIGP}
}

// SpeakerView lists the other announcers of a prefix from a speaker's
// global RIB: every path to exactly the prefix learned from a peer. A path
// with an empty AS path (an iBGP peer in the gateway's own AS) is
// attributed to LocalASN.
type SpeakerView struct {
	Speaker  SpeakerPaths
	LocalASN uint32
}

// Announcers implements AnnouncerView.
func (v SpeakerView) Announcers(ctx context.Context, prefix netip.Prefix) ([]Announcer, error) {
	family := bgp.AFamilyIPv4Unicast
	if prefix.Addr().Is6() {
		family = bgp.AFamilyIPv6Unicast
	}
	paths, err := v.Speaker.GetRIB(ctx, family, bgp.RIBLocal)
	if err != nil {
		return nil, fmt.Errorf("anycast: listing the announcers of %s: %w", prefix, err)
	}
	want := prefix.Masked()
	var out []Announcer
	for _, p := range paths {
		if p == nil || p.Prefix.Masked() != want || !p.SourceID.IsValid() || p.Stale {
			continue
		}
		origin := v.LocalASN
		if n := len(p.ASPath); n > 0 {
			origin = p.ASPath[n-1]
		}
		out = append(out, Announcer{Source: p.SourceID, OriginASN: origin})
	}
	return out, nil
}
