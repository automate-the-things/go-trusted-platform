// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package ipsec

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// carrierProto is the IP protocol number of carrier c, as a packet has it.
func carrierProto(t *testing.T, c Carrier) uint8 {
	t.Helper()
	protos := map[Carrier]uint8{CarrierGRE: 47, CarrierGRE6: 47, CarrierIPIP: 4}
	proto, ok := protos[c]
	if !ok {
		t.Fatalf("no protocol for carrier %q", c)
	}
	return proto
}

func TestCarrierBlock_SelectsOnlyTheCarrier(t *testing.T) {
	ctx := context.Background()
	const gre, ipip, esp, udp = 47, 4, unix.IPPROTO_ESP, unix.IPPROTO_UDP
	tests := []struct {
		carrier       Carrier
		local, remote string
		third         string
		other         uint8 // the protocol of the other carrier
	}{
		{CarrierGRE, "192.0.2.6", "203.0.113.100", "203.0.113.101", ipip},
		{CarrierIPIP, "192.0.2.6", "203.0.113.100", "203.0.113.101", gre},
		{CarrierGRE6, "2001:db8:1::6", "2001:db8:2::100", "2001:db8:2::101", ipip},
	}
	for _, tt := range tests {
		t.Run(string(tt.carrier), func(t *testing.T) {
			x := newFakeXFRM()
			pair := endpointPair{addr(tt.local), addr(tt.remote)}
			block := carrierBlock{handle: x}
			// Twice: the second install replaces the first.
			for range 2 {
				if err := block.install(ctx, pair, tt.carrier); err != nil {
					t.Fatalf("install: %v", err)
				}
			}
			if len(x.spd) != 2 {
				t.Fatalf("SPD holds %d policies, want one out and one in", len(x.spd))
			}

			out, in, fwd := netlink.XFRM_DIR_OUT, netlink.XFRM_DIR_IN, netlink.XFRM_DIR_FWD
			local, remote, third := pair.local, pair.remote, addr(tt.third)
			proto := carrierProto(t, tt.carrier)
			for _, f := range []struct {
				name string
				flow flow
				want string
			}{
				{"carrier out", flow{dir: out, src: local, dst: remote, proto: proto}, "block"},
				{"carrier in", flow{dir: in, src: remote, dst: local, proto: proto}, "block"},
				{"other carrier out", flow{dir: out, src: local, dst: remote, proto: tt.other}, "none"},
				{"ESP out", flow{dir: out, src: local, dst: remote, proto: esp}, "none"},
				{"IKE in", flow{dir: in, src: remote, dst: local, proto: udp}, "none"},
				{"carrier to a third host", flow{dir: out, src: local, dst: third, proto: proto}, "none"},
				{"carrier from a third host", flow{dir: in, src: third, dst: local, proto: proto}, "none"},
				{"carrier from another local address", flow{dir: out, src: third, dst: remote, proto: proto}, "none"},
				{"carrier routed through", flow{dir: fwd, src: local, dst: remote, proto: proto}, "none"},
			} {
				if got := action(x.lookup(f.flow)); got != f.want {
					t.Errorf("%s: policy = %s, want %s", f.name, got, f.want)
				}
			}

			// Twice: the second finds nothing to remove.
			for range 2 {
				if err := block.remove(ctx, pair, tt.carrier); err != nil {
					t.Fatalf("remove: %v", err)
				}
			}
			if len(x.spd) != 0 {
				t.Fatalf("SPD still holds %d policies", len(x.spd))
			}
		})
	}
}

func TestCarrierBlock_BelowEveryCharonPolicy(t *testing.T) {
	x := newFakeXFRM()
	pair := endpointPair{addr("192.0.2.6"), addr("203.0.113.100")}
	if err := (&carrierBlock{handle: x}).install(context.Background(), pair, CarrierGRE); err != nil {
		t.Fatalf("install: %v", err)
	}
	host := func(a netip.Addr) *net.IPNet { return &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(32, 32)} }
	for _, f := range []flow{
		{dir: netlink.XFRM_DIR_OUT, src: pair.local, dst: pair.remote, proto: 47},
		{dir: netlink.XFRM_DIR_IN, src: pair.remote, dst: pair.local, proto: 47},
	} {
		block := x.lookup(f)
		if action(block) != "block" || block.Priority != blockPriority {
			t.Fatalf("%s: policy = %+v, want a block at the floor's priority", f.dir, block)
		}
		// charon's policies stay under a million. The least specific one it
		// could install for the pair still stands above the block.
		charon := &netlink.XfrmPolicy{Src: host(f.src), Dst: host(f.dst), Dir: f.dir, Priority: 1_000_000,
			Tmpls: []netlink.XfrmPolicyTmpl{{Proto: netlink.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TRANSPORT}}}
		if err := x.XfrmPolicyUpdate(charon); err != nil {
			t.Fatalf("charon policy: %v", err)
		}
		if got := x.lookup(f); got != charon {
			t.Fatalf("%s: charon's policy lost to %s", f.dir, action(got))
		}
	}
}

func TestCarrierBlock_Failures(t *testing.T) {
	pair := endpointPair{addr("192.0.2.6"), addr("203.0.113.100")}
	x := newFakeXFRM()
	block := carrierBlock{handle: x}
	var opErr *OpError

	x.updateErr = errInjected
	if err := block.install(context.Background(), pair, CarrierGRE); !errors.As(err, &opErr) || !errors.Is(err, errInjected) {
		t.Fatalf("install with a failing kernel: err = %v", err)
	}
	x.updateErr = nil
	if err := block.install(context.Background(), pair, CarrierGRE); err != nil {
		t.Fatalf("install: %v", err)
	}
	x.delErr = errInjected
	if err := block.remove(context.Background(), pair, CarrierGRE); !errors.As(err, &opErr) || !errors.Is(err, errInjected) {
		t.Fatalf("remove with a failing kernel: err = %v", err)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := block.install(cancelled, pair, CarrierGRE); !errors.Is(err, context.Canceled) {
		t.Fatalf("install with a cancelled context: err = %v", err)
	}
	if err := block.remove(cancelled, pair, CarrierGRE); !errors.Is(err, context.Canceled) {
		t.Fatalf("remove with a cancelled context: err = %v", err)
	}
	if err := block.install(context.Background(), pair, "vxlan"); !errors.Is(err, ErrUnknownCarrier) {
		t.Fatalf("install of an unknown carrier: err = %v", err)
	}
}
