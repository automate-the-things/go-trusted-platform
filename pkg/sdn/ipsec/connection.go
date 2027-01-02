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
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipsec/config"
	"golang.org/x/sys/unix"
)

// dpdDelay is how long an idle IKE_SA waits before probing its peer.
const dpdDelay = 30 * time.Second

// portForm limits IPsec between two hosts to one TCP port of one of them.
// The traffic selectors, the kernel policies and the packet filter all take
// the port from it. The zero value is the form between nodes, which covers
// every packet.
type portForm struct {
	// server is the address the port is served on.
	server netip.Addr
	port   uint16
	// serving is true on the server itself and false on its clients.
	serving bool
}

// newPortForm is the port form of a valid configuration whose local address
// is local, or the zero value when it has none.
func newPortForm(cfg *config.Config, local netip.Addr) portForm {
	server, port, ok := cfg.ServerPort()
	if !ok {
		return portForm{}
	}
	return portForm{server: server, port: port, serving: server == local}
}

// enabled reports whether IPsec is limited to the port.
func (p portForm) enabled() bool { return p.port != 0 }

// selectors renders the local and the remote traffic selector: TCP between
// the ends' own addresses, to and from the port at the server's end and any
// port at the client's.
func (p portForm) selectors() (local, remote []string) {
	client := []string{"dynamic[" + strconv.Itoa(unix.IPPROTO_TCP) + "]"}
	server := []string{"dynamic[" + strconv.Itoa(unix.IPPROTO_TCP) + "/" + strconv.Itoa(int(p.port)) + "]"}
	if p.serving {
		return server, client
	}
	return client, server
}

// connection renders the load-conn section for pair: one IKEv2 connection
// between the two addresses, both sides authenticated by certificate with
// the identity pinned to the address, and the profile's CHILD_SA. The
// overlay's covers every packet between the two VTEPs, VXLAN and the BGP
// session alike, and is trapped, so the first packet negotiates it. In the
// port form it covers the server's port alone.
//
// The local certificate and key are not named here: charon picks the
// certificate loaded with load-cert whose subject alternative name is the
// local address, and the key in the loaded token that matches it.
//
// The peer's chain must contain root, the root of the tunnel identity
// loaded: charon refuses a peer certificate that chains only to another
// CA it happens to hold.
func (s *settings) connection(pair endpointPair, root *x509.Certificate) *Connection {
	local, remote := pair.local.String(), pair.remote.String()
	children := s.profile.children(childSettings{
		replayWindow: s.replayWindow,
		rekeyTime:    s.rekeyTime,
		protocols:    s.protocols,
	})
	if s.port.enabled() {
		for name, child := range children {
			child.LocalTS, child.RemoteTS = s.port.selectors()
			children[name] = child
		}
	}
	return &Connection{
		Version:     "2",
		LocalAddrs:  []string{local},
		RemoteAddrs: []string{remote},
		Proposals:   []string{ikeProposal},
		Mobike:      false,
		Unique:      "replace",
		ReauthTime:  seconds(s.reauthTime),
		DPDDelay:    seconds(dpdDelay),
		Local:       ConnAuth{Auth: "pubkey", ID: local},
		Remote: ConnAuth{
			Auth:       "pubkey",
			ID:         remote,
			Revocation: "strict",
			CACerts:    []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))},
		},
		Children: children,
	}
}

// seconds formats d in whole seconds, the unit strongSwan reads.
func seconds(d time.Duration) string {
	return strconv.FormatInt(int64(d/time.Second), 10) + "s"
}
