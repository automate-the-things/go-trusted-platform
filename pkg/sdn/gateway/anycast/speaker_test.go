package anycast

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
)

type fakeSpeaker struct {
	added, deleted []*bgp.Path
	rib            []*bgp.Path
	family         bgp.AddressFamily
	err            error
}

func (f *fakeSpeaker) AddPath(_ context.Context, p *bgp.Path) error {
	if f.err != nil {
		return f.err
	}
	f.added = append(f.added, p)
	return nil
}

func (f *fakeSpeaker) DeletePath(_ context.Context, p *bgp.Path) error {
	if f.err != nil {
		return f.err
	}
	f.deleted = append(f.deleted, p)
	return nil
}

func (f *fakeSpeaker) GetRIB(_ context.Context, family bgp.AddressFamily, rt bgp.RIBType) ([]*bgp.Path, error) {
	f.family = family
	if f.err != nil {
		return nil, f.err
	}
	if rt != bgp.RIBLocal {
		return nil, errors.New("only the global RIB is listed")
	}
	return f.rib, nil
}

func TestSpeakerRouterPaths(t *testing.T) {
	sp := &fakeSpeaker{}
	r := SpeakerRouter{Speaker: sp}
	ctx := context.Background()
	if err := r.Originate(ctx, netip.MustParsePrefix("192.0.2.9/24"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if err := r.Originate(ctx, netip.MustParsePrefix("2001:db8::/48"), netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatal(err)
	}
	if err := r.Withdraw(ctx, netip.MustParsePrefix("192.0.2.0/24")); err != nil {
		t.Fatal(err)
	}
	v4, v6 := sp.added[0], sp.added[1]
	if v4.Family != bgp.AFamilyIPv4Unicast || v4.Prefix != anycastPrefix || v4.NextHop != netip.IPv4Unspecified() || v4.Origin != bgp.OriginIGP {
		t.Errorf("v4 path = %+v", v4)
	}
	if v6.Family != bgp.AFamilyIPv6Unicast || v6.NextHop != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("v6 path = %+v", v6)
	}
	if len(sp.deleted) != 1 || sp.deleted[0].Prefix != anycastPrefix {
		t.Errorf("deleted = %+v", sp.deleted)
	}
	sp.err = errors.New("speaker not started")
	if err := r.Originate(ctx, anycastPrefix, netip.Addr{}); !errors.Is(err, sp.err) {
		t.Errorf("Originate error = %v, want it to wrap the speaker's", err)
	}
	if err := r.Withdraw(ctx, anycastPrefix); !errors.Is(err, sp.err) {
		t.Errorf("Withdraw error = %v, want it to wrap the speaker's", err)
	}
}

func TestSpeakerViewCountsLearnedPathsToThePrefix(t *testing.T) {
	peer := netip.MustParseAddr("198.51.100.2")
	ibgp := netip.MustParseAddr("198.51.100.3")
	sp := &fakeSpeaker{rib: []*bgp.Path{
		{Prefix: anycastPrefix}, // ours: no source
		{Prefix: anycastPrefix, SourceID: peer, ASPath: []uint32{64501, 64502}},
		{Prefix: anycastPrefix, SourceID: ibgp},                         // iBGP: our AS
		{Prefix: anycastPrefix, SourceID: peer, Stale: true},            // stale: gone
		{Prefix: netip.MustParsePrefix("192.0.2.0/25"), SourceID: peer}, // more specific
		nil,
	}}
	got, err := SpeakerView{Speaker: sp, LocalASN: 64500}.Announcers(context.Background(), anycastPrefix)
	if err != nil {
		t.Fatal(err)
	}
	want := []Announcer{{Source: peer, OriginASN: 64502}, {Source: ibgp, OriginASN: 64500}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("Announcers = %+v, want %+v", got, want)
	}
	if _, err := (SpeakerView{Speaker: sp}).Announcers(context.Background(), netip.MustParsePrefix("2001:db8::/48")); err != nil || sp.family != bgp.AFamilyIPv6Unicast {
		t.Fatalf("v6 lookup listed family %v, err %v", sp.family, err)
	}
	sp.err = errors.New("rib busy")
	if _, err := (SpeakerView{Speaker: sp}).Announcers(context.Background(), anycastPrefix); !errors.Is(err, sp.err) {
		t.Fatalf("error = %v, want it to wrap the speaker's", err)
	}
}

// The two adapters over one speaker drive an Originator end to end: the
// gateway originates, and withdraws on a failed verdict while a peer path
// is visible.
func TestOriginatorOverSpeakerAdapters(t *testing.T) {
	l := newLab()
	sp := &fakeSpeaker{}
	g := newGateway(t, l, "a", 1, func(_ *Config, d *Deps) {
		d.Router = SpeakerRouter{Speaker: sp}
		d.Announcers = SpeakerView{Speaker: sp, LocalASN: 64500}
	})
	rounds(l, 2, g)
	if len(sp.added) == 0 {
		t.Fatal("never originated through the speaker")
	}
	sp.rib = []*bgp.Path{{Prefix: anycastPrefix, SourceID: netip.MustParseAddr("198.51.100.2"), ASPath: []uint32{64501}}}
	g.verdicts.set(1, false, l.clock())
	rounds(l, 1, g)
	if len(sp.deleted) != 1 {
		t.Fatalf("withdraws through the speaker = %d, want 1", len(sp.deleted))
	}
}
