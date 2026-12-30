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
	"strconv"
	"time"
)

// dpdDelay is how long an idle IKE_SA waits before probing its peer.
const dpdDelay = 30 * time.Second

// connection renders the load-conn section for pair: one IKEv2 connection
// between the two addresses, both sides authenticated by certificate with
// the identity pinned to the address, and the profile's CHILD_SA. The
// overlay's covers every packet between the two VTEPs, VXLAN and the BGP
// session alike, and is trapped, so the first packet negotiates it.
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
		Children: s.profile.children(childSettings{
			replayWindow: s.replayWindow,
			rekeyTime:    s.rekeyTime,
			protocols:    s.protocols,
		}),
	}
}

// seconds formats d in whole seconds, the unit strongSwan reads.
func seconds(d time.Duration) string {
	return strconv.FormatInt(int64(d/time.Second), 10) + "s"
}
