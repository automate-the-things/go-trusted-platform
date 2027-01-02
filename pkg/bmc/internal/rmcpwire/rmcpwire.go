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

// Package rmcpwire is what the IPMI client of pkg/bmc shares with its
// simulator, pkg/bmc/rmcpsim, and with no other package: the numbers of the
// serial console and the envelope of an established RMCP+ session.
package rmcpwire

import (
	"log/slog"
	"slices"
)

// Numbers of IPMI 2.0 that the client and the simulator use.
const (
	// PayloadTypeSOL is the payload type of Serial Over LAN (Table 13-16).
	PayloadTypeSOL = 0x01

	// CmdGetAuthCapabilities is Get Channel Authentication Capabilities.
	CmdGetAuthCapabilities = 0x38
	// CmdActivatePayload is Activate Payload.
	CmdActivatePayload = 0x48
	// CmdDeactivatePayload is Deactivate Payload.
	CmdDeactivatePayload = 0x49
)

// Params is what the two ends of an RMCP+ session agreed on.
type Params struct {
	// CryptoAlgo and IntegrityAlgo are the negotiated algorithms.
	CryptoAlgo    uint8
	IntegrityAlgo uint8
	// LocalID is the session ID of packets to this end, PeerID the one of
	// packets from it (IPMI 2.0 Table 13-8).
	LocalID uint32
	PeerID  uint32
	// K1 is the integrity key and K2 the confidentiality key.
	K1, K2 []byte
	// Logger defaults to slog.Default() when nil.
	Logger *slog.Logger
}

// Envelope opens and wraps the packets of one end of an established RMCP+
// session. It numbers the packets it wraps in order.
type Envelope interface {
	// Open returns the payload and the payload type of a packet to this end.
	// It refuses a packet of another session, one without the negotiated
	// protection, one whose integrity check fails, and one that is not newer
	// than the last it returned.
	Open(packet []byte) (payload []byte, payloadType byte, err error)
	// WrapIPMI wraps an IPMI message for the other end.
	WrapIPMI(ipmiMsg []byte) ([]byte, error)
	// WrapSOL wraps a Serial Over LAN packet for the other end.
	WrapSOL(solPacket []byte) ([]byte, error)
}

// Suite is a pair of algorithms that the client of this build negotiates.
type Suite struct {
	AuthAlgo      uint8
	IntegrityAlgo uint8
}

// newEnvelope and suites are those of pkg/bmc, set when that package starts.
var (
	newEnvelope func(Params) Envelope
	suites      []Suite
)

// Register sets what NewEnvelope and Suites return. pkg/bmc calls it once, from
// its init: the envelope and the suites are those of its client.
func Register(envelope func(Params) Envelope, offered []Suite) {
	newEnvelope = envelope
	suites = offered
}

// Suites returns the suites that this build negotiates: a FIPS build has the
// approved one only. The program must import pkg/bmc.
func Suites() []Suite {
	return slices.Clone(suites)
}

// NewEnvelope returns the envelope of one end of a session. The program must
// import pkg/bmc.
func NewEnvelope(p Params) Envelope {
	return newEnvelope(p)
}
