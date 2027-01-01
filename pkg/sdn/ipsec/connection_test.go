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
	"encoding/pem"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipsec/config"
	govici "github.com/strongswan/govici/vici"
)

func TestConnNameRoundTrip(t *testing.T) {
	overlay4, overlay6 := addr("198.51.100.11"), addr("fd00:20::11")
	tests := []struct {
		profile profile
		pair    endpointPair
		name    string
	}{
		{overlayProfile(overlay4), endpointPair{overlay4, addr("198.51.100.1")}, "vtep-198.51.100.1"},
		{overlayProfile(overlay6), endpointPair{overlay6, addr("fd00:20::1")}, "vtep-fd00:20::1"},
		{relayProfile(), endpointPair{addr("198.51.100.6"), addr("203.0.113.100")}, "relay-198.51.100.6-203.0.113.100"},
		{relayProfile(), endpointPair{addr("192.0.2.6"), addr("203.0.113.100")}, "relay-192.0.2.6-203.0.113.100"},
		{relayProfile(), endpointPair{addr("fd00:20::6"), addr("fd00:30::100")}, "relay-fd00:20::6-fd00:30::100"},
	}
	for _, tt := range tests {
		if got := tt.profile.connName(tt.pair); got != tt.name {
			t.Errorf("connName(%v) = %q, want %q", tt.pair, got, tt.name)
		}
		if got, ok := tt.profile.connPair(tt.name); !ok || got != tt.pair {
			t.Errorf("connPair(%q) = %v, %v, want %v", tt.name, got, ok, tt.pair)
		}
	}

	foreign := []struct {
		profile profile
		names   []string
	}{
		{overlayProfile(overlay4), []string{"operator-test", "vtep-", "vtep-not-an-address",
			"relay-198.51.100.6-203.0.113.100"}},
		{relayProfile(), []string{"operator-test", "relay-", "relay-not-an-address", "relay-198.51.100.6",
			"relay-198.51.100.6-", "relay--203.0.113.100", "relay-198.51.100.6-203.0.113.100-1",
			"vtep-198.51.100.1", "vtep-198.51.100.6-203.0.113.100"}},
	}
	for _, tt := range foreign {
		for _, name := range tt.names {
			if pair, ok := tt.profile.connPair(name); ok {
				t.Errorf("the %q profile claimed %q as %v, a connection it did not name", tt.profile.prefix, name, pair)
			}
		}
	}
}

func TestConnectionRendering(t *testing.T) {
	s := &settings{
		profile:      overlayProfile(addr("198.51.100.11")),
		reauthTime:   36 * time.Hour,
		replayWindow: 4096,
	}
	root := newTestPKI(t).ca
	conn := s.connection(endpointPair{addr("198.51.100.11"), addr("198.51.100.30")}, root)
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))

	want := &Connection{
		Version:     "2",
		LocalAddrs:  []string{"198.51.100.11"},
		RemoteAddrs: []string{"198.51.100.30"},
		Proposals:   []string{ikeProposal},
		Unique:      "replace",
		ReauthTime:  "129600s",
		DPDDelay:    "30s",
		Local:       ConnAuth{Auth: "pubkey", ID: "198.51.100.11"},
		Remote:      ConnAuth{Auth: "pubkey", ID: "198.51.100.30", Revocation: "strict", CACerts: []string{rootPEM}},
		Children: map[string]ChildSA{"overlay": {
			Mode:         "transport",
			StartAction:  "trap",
			DPDAction:    "trap",
			CloseAction:  "trap",
			ESPProposals: []string{espProposal},
			ReplayWindow: 4096,
			LocalTS:      []string{"dynamic"},
			RemoteTS:     []string{"dynamic"},
		}},
	}
	if !reflect.DeepEqual(conn, want) {
		t.Fatalf("connection = %+v\nwant %+v", conn, want)
	}
}

// TestConnection_PortSelector checks the selectors of the port form at both
// ends: the port is the server's, so each end's local selector is the other
// end's remote one, and everything else of the connection stays as it is
// between nodes.
func TestConnection_PortSelector(t *testing.T) {
	root := newTestPKI(t).ca
	const client, server = "198.51.100.11", "198.51.100.1"
	for _, tt := range []struct {
		name          string
		local, remote string
		localTS       []string
		remoteTS      []string
	}{
		{"client", client, server, []string{"dynamic[6]"}, []string{"dynamic[6/10809]"}},
		{"server", server, client, []string{"dynamic[6/10809]"}, []string{"dynamic[6]"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			render := func(port *config.SinglePortConfig) *Connection {
				cfg := validConfig()
				cfg.LocalAddress, cfg.StaticPeers, cfg.SinglePort = tt.local, []string{tt.remote}, port
				filter, _ := newTestFilter(t, cfg)
				ctl, err := NewController(cfg, staticPeersOnly{}, filter, &fakeIdentity{})
				if err != nil {
					t.Fatalf("NewController: %v", err)
				}
				return ctl.cfg.connection(endpointPair{addr(tt.local), addr(tt.remote)}, root)
			}
			got := render(&config.SinglePortConfig{Server: server, Port: 10809})
			child := got.Children["overlay"]
			if !slices.Equal(child.LocalTS, tt.localTS) || !slices.Equal(child.RemoteTS, tt.remoteTS) {
				t.Fatalf("selectors = %v, %v, want %v, %v", child.LocalTS, child.RemoteTS, tt.localTS, tt.remoteTS)
			}

			child.LocalTS, child.RemoteTS = []string{"dynamic"}, []string{"dynamic"}
			got.Children["overlay"] = child
			if want := render(nil); !reflect.DeepEqual(got, want) {
				t.Fatalf("beside its selectors the connection = %+v\nwant %+v", got, want)
			}
		})
	}
}

// TestConnectionMessage checks the load-conn body charon receives: the
// option names, the yes/no and integer encodings, and that an unset
// option is left out rather than sent empty.
func TestConnectionMessage(t *testing.T) {
	s := &settings{profile: overlayProfile(addr("198.51.100.11")), reauthTime: time.Hour, replayWindow: 1024}
	root := newTestPKI(t).ca
	m, err := govici.MarshalMessage(s.connection(endpointPair{addr("198.51.100.11"), addr("198.51.100.30")}, root))
	if err != nil {
		t.Fatalf("MarshalMessage: %v", err)
	}
	for k, want := range map[string]string{"version": "2", "mobike": "no", "unique": "replace", "reauth_time": "3600s"} {
		if got := m.Get(k); got != want {
			t.Errorf("%s = %v, want %q", k, got, want)
		}
	}
	if got, _ := m.Get("remote_addrs").([]string); !slices.Equal(got, []string{"198.51.100.30"}) {
		t.Errorf("remote_addrs = %v", got)
	}
	local := section(t, m, "local")
	if local.Get("revocation") != nil {
		t.Error("the unset local revocation option was sent")
	}
	if got := section(t, m, "remote").Get("revocation"); got != "strict" {
		t.Errorf("remote revocation = %v, want strict", got)
	}
	// Only the peer's chain is constrained to the root: the local side
	// names no CA, so charon does not narrow its own certificate choice.
	if local.Get("cacerts") != nil {
		t.Error("a local cacerts constraint was sent")
	}
	wantCA := []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))}
	if got, _ := section(t, m, "remote").Get("cacerts").([]string); !slices.Equal(got, wantCA) {
		t.Errorf("remote cacerts = %v, want the root's PEM", got)
	}
	child := section(t, section(t, m, "children"), "overlay")
	if got := child.Get("replay_window"); got != "1024" {
		t.Errorf("replay_window = %v", got)
	}
}

// TestTunnelConnectionMessage checks the load-conn body of a relay tunnel's
// connection: its CHILD_SA selects the carriers' protocols alone, is made
// at once, uses the overlay's proposals and has a rekey time.
func TestTunnelConnectionMessage(t *testing.T) {
	root := newTestPKI(t).ca
	pair := endpointPair{addr("192.0.2.6"), addr("203.0.113.100")}
	base := settings{profile: relayProfile(), reauthTime: 36 * time.Hour}
	tests := []struct {
		name      string
		protocols []uint8
		selectors []string
	}{
		{"one carrier", []uint8{47}, []string{"dynamic[47]"}},
		{"two carriers", []uint8{4, 47}, []string{"dynamic[4]", "dynamic[47]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := base.with(childSettings{replayWindow: 2048, rekeyTime: 30 * time.Minute, protocols: tt.protocols})
			m, err := govici.MarshalMessage(s.connection(pair, root))
			if err != nil {
				t.Fatalf("MarshalMessage: %v", err)
			}
			if got, _ := m.Get("proposals").([]string); !slices.Equal(got, []string{ikeProposal}) {
				t.Errorf("proposals = %v, want the overlay's", got)
			}
			if got := m.Get("reauth_time"); got != "129600s" {
				t.Errorf("reauth_time = %v", got)
			}
			child := section(t, section(t, m, "children"), "relay")
			for k, want := range map[string]string{
				"mode": "transport", "start_action": "trap|start", "dpd_action": "trap", "close_action": "trap",
				"rekey_time": "1800s", "replay_window": "2048",
			} {
				if got := child.Get(k); got != want {
					t.Errorf("%s = %v, want %q", k, got, want)
				}
			}
			for k, want := range map[string][]string{
				"esp_proposals": {espProposal}, "local_ts": tt.selectors, "remote_ts": tt.selectors,
			} {
				if got, _ := child.Get(k).([]string); !slices.Equal(got, want) {
					t.Errorf("%s = %v, want %v", k, got, want)
				}
			}
		})
	}

	// The overlay names no rekey time, and its message says so.
	overlay := &settings{profile: overlayProfile(pair.local), reauthTime: time.Hour, replayWindow: 1024}
	m, err := govici.MarshalMessage(overlay.connection(pair, root))
	if err != nil {
		t.Fatalf("MarshalMessage: %v", err)
	}
	if got := section(t, section(t, m, "children"), "overlay").Get("rekey_time"); got != nil {
		t.Errorf("overlay rekey_time = %v, want none", got)
	}
}

func section(t *testing.T, m *govici.Message, name string) *govici.Message {
	t.Helper()
	s, ok := m.Get(name).(*govici.Message)
	if !ok {
		t.Fatalf("section %q missing", name)
	}
	return s
}
