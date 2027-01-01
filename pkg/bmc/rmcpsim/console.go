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

package rmcpsim

import (
	"encoding/binary"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// ConsoleBreakEcho is what the console sends back for a serial break.
const ConsoleBreakEcho = "<break>"

const (
	// ccPayloadActive is the completion code of Activate Payload while the
	// payload is active in another session (IPMI 2.0 Table 24-3).
	ccPayloadActive = 0x80
	// ccPayloadInactive is the completion code of Deactivate Payload when
	// the payload is not active (IPMI 2.0 Table 24-4).
	ccPayloadInactive = 0x80

	solHeaderSize      = 4
	solGenerateBreak   = 0x10
	solMaxSequence     = 0x0F
	solMaxPayloadBytes = 255
)

// consoleState is the state of the simulator's one serial console.
type consoleState struct {
	active bool
	// owner is the BMC session ID of the session that activated the console.
	owner uint32
	// seq is the sequence number of the last packet with data, 1 to 15.
	seq byte
	// clientSeq is the sequence number of the last packet of the client, 0
	// before the first one.
	clientSeq byte
	// answer is the reply to that packet, sent again when it comes again.
	answer []byte
}

func (s *Simulator) registerConsoleHandlers() {
	s.handlers[ipmiKey{bmc.NetFnApp, bmc.CmdActivatePayload}] = s.activateConsole
	s.handlers[ipmiKey{bmc.NetFnApp, bmc.CmdDeactivatePayload}] = s.deactivateConsole
}

// activateConsole answers Activate Payload. The console has one session.
func (s *Simulator) activateConsole(_ []byte) ([]byte, byte) {
	if s.console.active {
		return nil, ccPayloadActive
	}
	s.console = consoleState{active: true, owner: s.requestSession}
	// Auxiliary data(4), inbound size(2), outbound size(2), UDP port(2) and
	// VLAN(2). Port 0 keeps the console on the port of the session.
	resp := make([]byte, 12)
	binary.LittleEndian.PutUint16(resp[4:6], solMaxPayloadBytes)
	binary.LittleEndian.PutUint16(resp[6:8], solMaxPayloadBytes)
	return resp, ccSuccess
}

// deactivateConsole answers Deactivate Payload. Only the session that
// activated the console ends it.
func (s *Simulator) deactivateConsole(_ []byte) ([]byte, byte) {
	if !s.console.active || s.console.owner != s.requestSession {
		return nil, ccPayloadInactive
	}
	s.console = consoleState{}
	return nil, ccSuccess
}

// releaseConsole ends the console of a session that has closed.
func (s *Simulator) releaseConsole(bmcSessionID uint32) {
	if s.console.active && s.console.owner == bmcSessionID {
		s.console = consoleState{}
	}
}

// handleSOL answers a Serial Over LAN packet: it acknowledges the packet and
// sends back what it carries. It takes packets only from the session that
// activated the console, and only in sequence: 1 to 15, then 1 again. A copy of
// the last packet gets the answer of the first one; any other number is dropped.
func (s *Simulator) handleSOL(packet []byte, isEncrypted, isAuthenticated bool) []byte {
	bmcSessionID := binary.LittleEndian.Uint32(packet[6:10])
	s.sessMu.Lock()
	sess, ok := s.sessions[bmcSessionID]
	if !ok || sess.k2 == nil {
		s.sessMu.Unlock()
		return nil
	}
	k1, k2 := sess.k1, sess.k2
	authAlgo, clientSessionID := sess.authAlgo, sess.clientSessionID
	s.sessMu.Unlock()

	end := 16 + int(binary.LittleEndian.Uint16(packet[14:16]))
	if !s.console.active || s.console.owner != bmcSessionID || !isEncrypted || !isAuthenticated || end > len(packet) {
		return nil
	}
	sol, err := bmc.DecryptSessionPayload(bmc.CryptoAlgoAESCBC128, k2, packet[16:end])
	if err != nil {
		s.logger.Debug("rmcpsim: decrypt console packet", "err", err)
		return nil
	}
	// Sequence number 0 marks a packet that only acknowledges.
	if len(sol) < solHeaderSize || sol[0] == 0 {
		return nil
	}

	if sol[0] == s.console.clientSeq {
		return s.console.answer
	}
	if want := s.console.clientSeq%solMaxSequence + 1; sol[0] != want {
		s.logger.Debug("rmcpsim: console packet out of sequence", "seq", sol[0], "want", want)
		return nil
	}

	typed := sol[solHeaderSize:]
	echo := typed
	if sol[3]&solGenerateBreak != 0 {
		echo = []byte(ConsoleBreakEcho)
	}
	s.console.seq = s.console.seq%solMaxSequence + 1
	reply := append([]byte{s.console.seq, sol[0], byte(len(typed)), 0}, echo...)

	integAlgo := uint8(bmc.IntegrityAlgoHMACSHA1_96)
	if authAlgo == bmc.AuthAlgoHMACSHA256 {
		integAlgo = uint8(bmc.IntegrityAlgoHMACSHA256_128)
	}
	wrapped, err := bmc.WrapSOLSessionPayload(bmc.CryptoAlgoAESCBC128, integAlgo, clientSessionID, k1, k2, reply)
	if err != nil {
		s.logger.Debug("rmcpsim: wrap console packet", "err", err)
		return nil
	}
	s.console.clientSeq = sol[0]
	s.console.answer = wrapped
	return wrapped
}
