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
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/internal/rmcpwire"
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
	// answer is the SOL packet that answers it, sent again when it comes again.
	answer []byte
}

func (s *Simulator) registerConsoleHandlers() {
	s.handlers[ipmiKey{bmc.NetFnApp, rmcpwire.CmdActivatePayload}] = s.activateConsole
	s.handlers[ipmiKey{bmc.NetFnApp, rmcpwire.CmdDeactivatePayload}] = s.deactivateConsole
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
func (s *Simulator) handleSOL(packet []byte) []byte {
	sess, sol, ok := s.openPacket(packet)
	if !ok || !s.console.active || s.console.owner != sess.bmcSessionID {
		return nil
	}
	// Sequence number 0 marks a packet that only acknowledges.
	if len(sol) < solHeaderSize || sol[0] == 0 {
		return nil
	}

	if sol[0] == s.console.clientSeq {
		return s.wrapAnswer(sess)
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

	s.console.clientSeq = sol[0]
	s.console.answer = reply
	return s.wrapAnswer(sess)
}

// wrapAnswer wraps the console's last answer in a new packet: a copy of an
// answer is a packet of its own, with its own session sequence number.
func (s *Simulator) wrapAnswer(sess *session) []byte {
	wrapped, err := sess.envelope.WrapSOL(s.console.answer)
	if err != nil {
		s.logger.Debug("rmcpsim: wrap console packet", "err", err)
		return nil
	}
	return wrapped
}
