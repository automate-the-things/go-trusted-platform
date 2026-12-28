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
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// endpointPair is the two addresses a connection runs between. Two pairs
// may share a remote: they are two connections.
type endpointPair struct {
	local, remote netip.Addr
}

// compare orders pairs by remote, then by local address.
func (p endpointPair) compare(q endpointPair) int {
	return cmp.Or(p.remote.Compare(q.remote), p.local.Compare(q.local))
}

// profile is what tells one controller's connections from another's in the
// same charon: how they are named, and the CHILD_SA they carry.
type profile struct {
	// prefix starts the name of every connection of the profile. A
	// connection without it belongs to someone else and is left alone.
	prefix string
	// local is the one address every connection of the profile runs from.
	// Their names then carry the remote alone. It is the zero Addr when each
	// pair has its own local address, and the names carry both.
	local netip.Addr
	// child names the one CHILD_SA of a connection.
	child string
	// startAction is what charon does with the CHILD_SA once the connection
	// is loaded.
	startAction string
}

// overlayProfile is the profile of the overlay's connections from the VTEP
// address local, named vtep-<remote>. Their CHILD_SA waits for a packet.
func overlayProfile(local netip.Addr) profile {
	return profile{prefix: "vtep-", local: local, child: "overlay", startAction: "trap"}
}

// relayProfile is the profile of the connections to transit relays, named
// relay-<local>-<remote>. Their CHILD_SA is made at once.
func relayProfile() profile {
	return profile{prefix: "relay-", child: "relay", startAction: "trap|start"}
}

// connName names the connection of pair.
func (p profile) connName(pair endpointPair) string {
	if p.local.IsValid() {
		return p.prefix + pair.remote.String()
	}
	return p.prefix + pair.local.String() + "-" + pair.remote.String()
}

// connPair recovers the pair from a connection name, or reports false for
// a name the profile did not give.
func (p profile) connPair(name string) (endpointPair, bool) {
	rest, ok := strings.CutPrefix(name, p.prefix)
	if !ok {
		return endpointPair{}, false
	}
	pair := endpointPair{local: p.local}
	var err error
	if !p.local.IsValid() {
		var local string
		if local, rest, ok = strings.Cut(rest, "-"); !ok {
			return endpointPair{}, false
		}
		if pair.local, err = netip.ParseAddr(local); err != nil {
			return endpointPair{}, false
		}
	}
	if pair.remote, err = netip.ParseAddr(rest); err != nil {
		return endpointPair{}, false
	}
	return pair, true
}

// childSettings are the parameters of a connection's CHILD_SA. Zero values
// leave the choice to charon.
type childSettings struct {
	replayWindow uint32
	rekeyTime    time.Duration
	// protocols are the IP protocols the CHILD_SA carries, in order and
	// each once. Empty means every packet between the pair.
	protocols []uint8
}

// equal reports whether s and o make the same CHILD_SA.
func (s childSettings) equal(o childSettings) bool {
	return s.replayWindow == o.replayWindow && s.rekeyTime == o.rekeyTime && slices.Equal(s.protocols, o.protocols)
}

// selectors renders the traffic selectors, which are the same for both
// ends: the ends' own addresses, for every protocol or for protocols alone.
func (s childSettings) selectors() []string {
	if len(s.protocols) == 0 {
		return []string{"dynamic"}
	}
	out := make([]string, 0, len(s.protocols))
	for _, proto := range s.protocols {
		out = append(out, "dynamic["+strconv.Itoa(int(proto))+"]")
	}
	return out
}

// children renders the one CHILD_SA of a connection: transport mode, for
// the packets between the pair that s selects. When it closes or its peer
// goes quiet it falls back to the trap, never to cleartext.
func (p profile) children(s childSettings) map[string]ChildSA {
	child := ChildSA{
		Mode:         "transport",
		StartAction:  p.startAction,
		DPDAction:    "trap",
		CloseAction:  "trap",
		ESPProposals: []string{espProposal},
		ReplayWindow: s.replayWindow,
		LocalTS:      s.selectors(),
		RemoteTS:     s.selectors(),
	}
	if s.rekeyTime > 0 {
		child.RekeyTime = seconds(s.rekeyTime)
	}
	return map[string]ChildSA{p.child: child}
}
