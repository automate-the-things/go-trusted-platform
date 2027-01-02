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

package bgp

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	api "github.com/osrg/gobgp/v4/api"
)

// A path learned from a peer names the peer in SourceID; a locally
// originated one, which GoBGP lists with no usable neighbor address, leaves
// it invalid (anycast-origination counts other announcers by it).
func TestAPIPathToPathSourceID(t *testing.T) {
	s := &Speaker{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	nlri := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{Prefix: "192.0.2.0", PrefixLen: 24}}}
	cases := map[string]netip.Addr{
		"198.51.100.7": netip.MustParseAddr("198.51.100.7"),
		"<nil>":        {},
		"":             {},
		"0.0.0.0":      {},
	}
	for neighbor, want := range cases {
		got := s.apiPathToPath(&api.Path{Nlri: nlri, NeighborIp: neighbor}, AFamilyIPv4Unicast)
		if got == nil {
			t.Fatalf("neighbor %q: nil path", neighbor)
		}
		if got.SourceID != want {
			t.Errorf("neighbor %q: SourceID = %v, want %v", neighbor, got.SourceID, want)
		}
		if got.Prefix != netip.MustParsePrefix("192.0.2.0/24") {
			t.Errorf("neighbor %q: prefix = %v", neighbor, got.Prefix)
		}
	}
}
