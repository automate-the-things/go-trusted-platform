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
	"net"
	"time"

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
	solNACK            = 0x40
	solMaxSequence     = 0x0F
	solMaxPayloadBytes = 255

	// consoleOutputBytes is how much output waits for the client. Input whose
	// echo has no room is refused.
	consoleOutputBytes = 64 * 1024
	// consoleRetry is how long a packet of output waits for its
	// acknowledgement before it is sent again.
	consoleRetry = 250 * time.Millisecond
)

// consoleState is the state of the simulator's one serial console.
type consoleState struct {
	active bool
	// owner is the BMC session ID of the session that activated the console.
	owner uint32
	// client is where the last packet of the owner came from.
	client *net.UDPAddr

	// output is what the client has not acknowledged. Its first sent bytes are
	// in the packet with sequence number seq, 1 to 15; sent is 0 when no packet
	// waits for its acknowledgement.
	output []byte
	sent   int
	seq    byte
	// retry is when that packet is sent again.
	retry time.Time

	// clientSeq is the sequence number of the last packet of the client, 0
	// before the first one. accepted and status are the answer to it.
	clientSeq byte
	accepted  byte
	status    byte
}

// take takes the input of the client's next packet and queues its echo, or
// refuses it when the echo has no room.
func (c *consoleState) take(seq byte, typed, echo []byte) {
	c.clientSeq, c.accepted, c.status = seq, 0, solNACK
	if len(c.output)+len(echo) <= consoleOutputBytes {
		c.output = append(c.output, echo...)
		c.accepted, c.status = byte(len(typed)), 0
	}
}

// acknowledge drops the characters the client has accepted of packet seq. The
// rest of that packet goes out under the next number. It reports whether the
// packet no longer waits.
func (c *consoleState) acknowledge(seq, accepted byte) bool {
	if c.sent == 0 || seq != c.seq || accepted == 0 {
		return false
	}
	c.output = c.output[min(int(accepted), c.sent):]
	c.sent = 0
	return true
}

// packet returns the SOL packet that answers the client's last packet and
// carries the output that waits. Output that was sent before keeps its number,
// so the client can tell the copy.
func (c *consoleState) packet() []byte {
	if c.sent == 0 && len(c.output) > 0 {
		c.sent = min(len(c.output), solMaxPayloadBytes-solHeaderSize)
		c.seq = c.seq%solMaxSequence + 1
	}
	var seq byte
	if c.sent > 0 {
		seq = c.seq
		c.retry = time.Now().Add(consoleRetry)
	}
	return append([]byte{seq, c.clientSeq, c.accepted, c.status}, c.output[:c.sent]...)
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
// the last packet is answered as the first one; a packet with any other number
// is dropped with its acknowledgement.
// Output stays queued until the client has acknowledged it.
func (s *Simulator) handleSOL(packet []byte) []byte {
	sess, sol, ok := s.openPacket(packet)
	if !ok || !s.console.active || s.console.owner != sess.bmcSessionID || len(sol) < solHeaderSize {
		return nil
	}
	s.console.client = s.requestClient
	// Sequence number 0 marks a packet that only acknowledges.
	seq := sol[0]
	if want := s.console.clientSeq%solMaxSequence + 1; seq != 0 && seq != s.console.clientSeq && seq != want {
		s.logger.Debug("rmcpsim: console packet out of sequence", "seq", seq, "want", want)
		return nil
	}
	released := s.console.acknowledge(sol[1], sol[2])
	if seq == 0 {
		if !released || len(s.console.output) == 0 {
			return nil
		}
		return s.wrapConsolePacket(sess)
	}
	if seq == s.console.clientSeq {
		return s.wrapConsolePacket(sess)
	}

	typed := sol[solHeaderSize:]
	echo := typed
	if sol[3]&solGenerateBreak != 0 {
		echo = []byte(ConsoleBreakEcho)
	}
	s.console.take(seq, typed, echo)
	return s.wrapConsolePacket(sess)
}

// wrapConsolePacket wraps the console's packet in a new envelope: a copy of a
// packet has its own session sequence number.
func (s *Simulator) wrapConsolePacket(sess *session) []byte {
	wrapped, err := sess.envelope.WrapSOL(s.console.packet())
	if err != nil {
		s.logger.Debug("rmcpsim: wrap console packet", "err", err)
		return nil
	}
	return wrapped
}

// consoleDeadline is when unacknowledged output is sent again; zero when none
// waits.
func (s *Simulator) consoleDeadline() time.Time {
	if s.console.sent == 0 {
		return time.Time{}
	}
	return s.console.retry
}

// resendConsole returns the output that waits for its acknowledgement and where
// it goes.
func (s *Simulator) resendConsole() ([]byte, *net.UDPAddr) {
	s.sessMu.Lock()
	sess := s.sessions[s.console.owner]
	s.sessMu.Unlock()
	if sess == nil || s.console.sent == 0 || s.console.client == nil {
		return nil, nil
	}
	return s.wrapConsolePacket(sess), s.console.client
}
