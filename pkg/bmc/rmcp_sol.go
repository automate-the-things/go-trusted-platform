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

package bmc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/internal/rmcpwire"
)

// IPMI command codes for SOL payload activation.
const (
	cmdActivatePayload   = rmcpwire.CmdActivatePayload
	cmdDeactivatePayload = rmcpwire.CmdDeactivatePayload
)

// SOL payload constants.
const (
	// solPayloadInstanceDefault is the IPMI 2.0 default SOL payload instance
	// (Table 24-2). Most BMCs route serial-console bytes to this instance.
	// A board whose BMC wires SOL to a second UART may route to instance
	// 0x02 instead. The activation site
	// accepts a per-call override so vendor quirks can supply the correct
	// instance from pkg/quirks.
	solPayloadInstanceDefault = 0x01
)

// Status bits of a SOL packet from the BMC (IPMI 2.0 Table 15-2, byte 4).
const (
	solStatusBreakDetect     = 0x04
	solStatusTransmitOverrun = 0x08
	// solStatusDeactivating says the payload is deactivated or being
	// deactivated.
	solStatusDeactivating = 0x10
	// solStatusUnavailable says the BMC cannot take characters now.
	solStatusUnavailable = 0x20
	// solStatusNACK says the packet the BMC names was not taken as sent.
	solStatusNACK = 0x40
)

// solOpGenerateBreak is the operation bit of a SOL packet to the BMC that
// asks for a serial break (IPMI 2.0 Table 15-2, byte 4).
const solOpGenerateBreak = 0x10

// solMaxSequence is the last packet sequence number. The field is 4 bits
// wide and 0 marks a packet that only acknowledges, so a packet with data
// or a break takes 1 to 15 (IPMI 2.0 Table 15-2).
const solMaxSequence = 0x0F

// solOutputPackets is how many packets of output wait for the reader. At most
// maxUDPRecvSize bytes each, they bound what a console that nobody reads holds.
const solOutputPackets = 1024

const (
	// solAckTimeout is how long one packet waits for the BMC's answer, and
	// how long a refused packet waits before it is sent again.
	solAckTimeout = 500 * time.Millisecond
	// solMaxAttempts bounds how often characters, or a break, are sent with
	// none of them taken.
	solMaxAttempts = 6
)

// SOL Activate Payload auxiliary data byte 2 bit definitions
// per IPMI 2.0 spec Table 24-2.
const (
	// solAuxHandshakeAssert sets bit 3 to assert CTS, DCD, and DSR on the
	// baseboard UART at SOL activation. Without this bit the serial device
	// (BIOS/OS) sees the modem-control signals low and will not transmit.
	solAuxHandshakeAssert = 0x08

	// solAuxAlertDefer sets bit 2 to defer shared serial alerts instead of
	// failing the activation when an alert is in progress.
	solAuxAlertDefer = 0x04
)

// solHeaderSize is the number of bytes in the SOL packet header
// (sequence, ack sequence, accepted char count, operation/status).
const solHeaderSize = 4

// maxSOLWriteSize bounds the character data of one SOL packet. The SOL
// accepted character count is a single byte (IPMI 2.0 Table 15-2), so a
// packet never carries more than 255 characters.
const maxSOLWriteSize = 255

// SOLSession manages a Serial Over LAN session over an authenticated RMCP+
// session. It implements io.ReadWriteCloser for bidirectional character
// streaming with the BMC serial console.
type SOLSession struct {
	session *rmcpSession
	logger  *slog.Logger
	// writeMu admits one writer at a time: a packet is in flight until the
	// BMC has answered it. It guards lastSeq.
	writeMu sync.Mutex
	// lastSeq is the sequence number of the last packet sent, 0 before the
	// first one.
	lastSeq byte
	// answers carries the BMC's acknowledgements from the receive loop to the
	// writer.
	answers chan solAnswer
	// maxChunk is the most characters one packet to this BMC carries; 0 is
	// maxSOLWriteSize.
	maxChunk int
	// taken is the last packet of output taken from the BMC: its sequence
	// number times 256 plus how many characters it had, and 0 before the first
	// one. It is one value, so an acknowledgement has the number and the count
	// of the same packet.
	taken  atomic.Uint32
	output chan []byte
	done   chan struct{}
	// loopDone is closed when receiveLoop has returned. While the loop
	// runs it owns the socket's reads, so Deactivate waits on it before
	// sending Deactivate Payload — otherwise the loop could consume that
	// command's response. nil when no loop was started.
	loopDone chan struct{}
	active   atomic.Bool
	// payloadInstance is the IPMI 2.0 SOL payload instance this session
	// activated against. Stored so Deactivate sends the matching instance.
	payloadInstance byte
	// bytesReceived counts SOL data bytes the receive loop has received
	// from the BMC, counted before they are handed to the output channel. Inspected by callers (e.g. the bmc console
	// CLI command) to detect a "session activated, no data ever arrived"
	// outcome — almost always a wrong-payload-instance symptom.
	bytesReceived atomic.Uint64
	// release, when set by the owning ipmiClient, returns the client's
	// lifecycle pin the console holds for as long as it is active. It
	// runs exactly once, from the first Deactivate.
	release     func()
	releaseOnce sync.Once
}

// solAnswer is what the BMC said about one packet of the console.
type solAnswer struct {
	seq      byte
	accepted int
	nack     bool
}

// releasePin returns the owning client's lifecycle pin, once.
func (sol *SOLSession) releasePin() {
	sol.releaseOnce.Do(func() {
		if sol.release != nil {
			sol.release()
		}
	})
}

// PayloadInstance returns the IPMI 2.0 SOL payload instance this session
// activated against (0x01 on every board measured so far; 0x02 where a
// BMC routes a second UART).
func (sol *SOLSession) PayloadInstance() byte {
	return sol.payloadInstance
}

// BytesReceived returns the number of SOL data bytes the BMC has streamed
// during the lifetime of this session. Zero after a successful Activate
// almost always indicates the payload instance does not match the UART
// the BMC routes serial-console output to.
func (sol *SOLSession) BytesReceived() uint64 {
	return sol.bytesReceived.Load()
}

// Compile-time interface checks.
var (
	_ io.Reader = (*SOLSession)(nil)
	_ io.Writer = (*SOLSession)(nil)
	_ io.Closer = (*SOLSession)(nil)
)

// ActivateSOL activates a SOL payload on the RMCP+ session and starts the
// background receive loop. The returned SOLSession implements io.ReadWriteCloser.
//
// Most BMCs route serial-console bytes to payload instance 0x01. Pass 0 to
// accept that default. A board whose BMC routes a second UART may use
// instance 0x02 — pkg/quirks supplies the correct instance via the
// SOLPayloadInstance field; callers should resolve the quirk and pass the
// resulting value here. Any value 0x01-0x0F is permitted per IPMI 2.0
// Table 24-2.
func (s *rmcpSession) ActivateSOL(ctx context.Context, payloadInstance byte) (*SOLSession, error) {
	if s.conn == nil || s.closed.Load() {
		return nil, ErrSessionClosed{}
	}

	// Default to instance 0x01 when the caller passes 0 (no preference).
	// This preserves prior behaviour for callers that don't yet consult
	// the quirk registry.
	if payloadInstance == 0 {
		payloadInstance = solPayloadInstanceDefault
	}

	// Build Activate Payload request data per IPMI 2.0 spec Table 24-2.
	// byte 0: payload type (0x01 = SOL)
	// byte 1: payload instance
	// byte 2-5: auxiliary data (encryption forced, authentication forced, etc.)
	activateData := make([]byte, 6)
	activateData[0] = payloadTypeSOL
	activateData[1] = payloadInstance

	// Auxiliary data byte 2 per IPMI 2.0 spec Table 24-2:
	//   bit 3: SOL startup handshake (0 = CTS/DCD/DSR deasserted, 1 = asserted)
	//   bit 2: shared serial alert behavior (0 = fail, 1 = defer to BMC)
	//   bit 1: test mode (0 = disabled)
	//   bit 0: authentication (0 = as negotiated in session)
	//
	// Bit 3 MUST be set to 1 so the BMC asserts CTS, DCD, and DSR on the
	// baseboard UART at activation time. Without these modem-control signals
	// the BIOS/OS serial console sees the link as "not ready" and will not
	// transmit -- the SOL receive loop sees only NUL bytes or nothing at all.
	//
	// Bit 2 is set to 1 (defer) so the BMC does not immediately fail the
	// activation if a shared serial alert is in progress; it queues the
	// alert for later delivery instead. This matches ipmitool behavior.
	activateData[2] = solAuxHandshakeAssert | solAuxAlertDefer
	activateData[3] = 0x00
	activateData[4] = 0x00
	activateData[5] = 0x00

	resp, err := s.Send(netFnApp, cmdActivatePayload, activateData)
	if err != nil {
		return nil, ErrSOLActivateFailed{Cause: err}
	}

	// Response data per IPMI 2.0 spec Table 24-3:
	//   bytes 0-3 : auxiliary data
	//   bytes 4-5 : inbound payload size
	//   bytes 6-7 : outbound payload size
	//   bytes 8-9 : payload UDP port number   <-- CRITICAL
	//   bytes 10-11: payload VLAN number
	//
	// The "payload UDP port" tells us where the BMC will send SOL data
	// packets. On many BMCs (Supermicro X10/X11, some Dell, some HPE) this
	// is a DIFFERENT port from the RMCP+ session port (623). If we keep
	// listening on 623, every SOL data packet sent by the BMC arrives at
	// the wrong port and is dropped silently -- receiveLoop sees nothing.
	// ipmitool re-binds its socket to the new port; we must do the same.
	if len(resp) < 12 {
		return nil, ErrSOLActivateFailed{Cause: ErrPacketTooShort{Expected: 12, Actual: len(resp)}}
	}

	inboundSize := binary.LittleEndian.Uint16(resp[4:6])
	outboundSize := binary.LittleEndian.Uint16(resp[6:8])
	solUDPPort := binary.LittleEndian.Uint16(resp[8:10])

	s.logger.Info("bmc: SOL payload activated",
		"payload_instance", payloadInstance,
		"inbound_payload_size", inboundSize,
		"outbound_payload_size", outboundSize,
		"sol_udp_port", solUDPPort)

	// If the BMC advertised a non-zero SOL port and it differs from our
	// current session port, redial the UDP socket to that port. We use the
	// same remote IP, just a different port. The IPMI session sequence
	// numbers and crypto state remain valid because the session is keyed
	// by the BMC session ID inside the RMCP+ header, not by the UDP 5-tuple.
	if solUDPPort != 0 {
		if err := s.rebindForSOL(solUDPPort); err != nil {
			return nil, ErrSOLActivateFailed{Cause: err}
		}
	}

	sol := &SOLSession{
		session:         s,
		logger:          s.logger,
		output:          make(chan []byte, solOutputPackets),
		done:            make(chan struct{}),
		loopDone:        make(chan struct{}),
		answers:         make(chan solAnswer, solMaxSequence),
		maxChunk:        solChunkSize(inboundSize),
		payloadInstance: payloadInstance,
	}
	sol.active.Store(true)

	// Start the background receive loop.
	go sol.receiveLoop()

	return sol, nil
}

// solChunkSize returns how many characters one packet carries to a BMC whose
// inbound payload size is inboundSize, a size that counts the SOL header.
func solChunkSize(inboundSize uint16) int {
	if inboundSize <= solHeaderSize {
		return maxSOLWriteSize
	}
	return min(int(inboundSize)-solHeaderSize, maxSOLWriteSize)
}

// receiveLoop continuously reads RMCP+ messages from the UDP connection and
// demuxes SOL data packets into the output channel. It never waits for the
// reader, because the writer needs the answers it reads: output that has no
// room is not acknowledged, so the BMC keeps it and sends it again.
func (sol *SOLSession) receiveLoop() {
	defer close(sol.output)
	if sol.loopDone != nil {
		defer close(sol.loopDone)
	}

	for sol.active.Load() {
		data, payloadType, err := sol.session.receiveSOLMessage()
		if err != nil {
			if sol.active.Load() {
				sol.logger.Debug("bmc: SOL receive error", "error", err)
			}
			continue
		}

		// Only process SOL payload type messages.
		if payloadType != payloadTypeSOL {
			continue
		}

		// Parse SOL packet header.
		if len(data) < solHeaderSize {
			continue
		}

		// byte 0: packet sequence number (BMC -> console)
		// byte 1: packet ACK/NACK sequence number
		// byte 2: accepted character count
		// byte 3: operation/status
		// byte 4+: character data
		bmcSeqNum := data[0]
		charData := data[solHeaderSize:]

		if data[1] != 0 {
			sol.answer(solAnswer{seq: data[1], accepted: int(data[2]), nack: data[3]&solStatusNACK != 0})
		}

		ended := data[3]&solStatusDeactivating != 0
		// The BMC sends a packet again when the acknowledgement was lost. The
		// reader has its characters already.
		lastSeqNum, _ := sol.acknowledgement()
		repeated := bmcSeqNum != 0 && bmcSeqNum == lastSeqNum
		if len(charData) > 0 && !repeated {
			// Only this loop fills the channel, so room seen here is still
			// there for the send below.
			if len(sol.output) == cap(sol.output) && !ended {
				sol.logger.Debug("bmc: SOL output not taken, its reader is behind", "sequence", bmcSeqNum)
				continue
			}
			// Count before the hand-off: a reader that has the bytes must
			// see them counted.
			sol.bytesReceived.Add(uint64(len(charData)))
			select {
			case sol.output <- bytes.Clone(charData):
			case <-sol.done:
				return
			}
		}

		// Track the BMC's sequence number and character count for ACK responses.
		// Write() and sendACK() read them to populate the ACK fields.
		if bmcSeqNum != 0 {
			sol.taken.Store(uint32(bmcSeqNum)<<8 | uint32(byte(len(charData))))

			// Send an ACK back to the BMC so it knows we received the data and
			// will accept further input from the console.
			if err := sol.sendACK(); err != nil {
				sol.logger.Debug("bmc: SOL ACK send error", "error", err)
			}
		}

		if ended {
			// The BMC ended the payload: the output ends after its last
			// characters, and a reader gets io.EOF.
			sol.logger.Info("bmc: SOL payload ended by the BMC")
			return
		}
	}
}

// answer hands the BMC's answer to the writer. With no writer waiting the
// buffer fills, and an answer nobody waits for is dropped.
func (sol *SOLSession) answer(a solAnswer) {
	select {
	case sol.answers <- a:
	default:
	}
}

// acknowledgement returns the sequence number and the character count that
// acknowledge the last packet of output, both 0 before the first one.
func (sol *SOLSession) acknowledgement() (seq, count byte) {
	taken := sol.taken.Load()
	return byte(taken >> 8), byte(taken)
}

// sendACK sends an ACK-only SOL packet to the BMC acknowledging receipt of
// the last data packet. ACK-only packets have a sequence number of 0 and
// carry no character data.
func (sol *SOLSession) sendACK() error {
	solPacket := make([]byte, solHeaderSize)
	solPacket[0] = 0x00 // Sequence number 0 = ACK-only, no data
	solPacket[1], solPacket[2] = sol.acknowledgement()
	solPacket[3] = 0x00 // Normal operation

	return sol.session.sendSOLMessage(solPacket)
}

// Read reads character data received from the BMC serial console.
// It blocks until data is available or the session is closed.
func (sol *SOLSession) Read(p []byte) (int, error) {
	if !sol.active.Load() {
		return 0, ErrSOLSessionClosed{}
	}

	data, ok := <-sol.output
	if !ok {
		return 0, io.EOF
	}

	n := copy(p, data)
	return n, nil
}

// Write sends character data to the BMC serial console and returns how many
// characters the BMC acknowledged. Data longer than one SOL packet holds is
// sent as consecutive packets, each after the BMC has taken the one before.
// Characters the BMC does not take within the bounded retries are
// ErrSOLDeliveryFailed.
func (sol *SOLSession) Write(p []byte) (int, error) {
	sol.writeMu.Lock()
	defer sol.writeMu.Unlock()
	if !sol.active.Load() {
		return 0, ErrSOLSessionClosed{}
	}
	limit := sol.maxChunk
	if limit == 0 {
		limit = maxSOLWriteSize
	}
	written := 0
	for written < len(p) {
		n, err := sol.deliver(0, p[written:min(written+limit, len(p))])
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// SendBreak transmits a SOL serial-break to the BMC, and returns once the BMC
// has acknowledged it. The break is the "generate break" operation bit in an
// otherwise empty packet. This is useful for entering kernel debuggers or
// interrupting boot loaders over the serial console.
func (sol *SOLSession) SendBreak() error {
	sol.writeMu.Lock()
	defer sol.writeMu.Unlock()
	if !sol.active.Load() {
		return ErrSOLSessionClosed{}
	}
	_, err := sol.deliver(solOpGenerateBreak, nil)
	return err
}

// deliver sends p, or the operation alone when p is empty, until the BMC has
// taken all of it, and returns how many characters it took. A packet without
// an answer is sent again as it was, under its own sequence number, so the BMC
// can tell the copy from new input. An answered packet is finished: what it
// left over goes out under the next number. The caller holds writeMu.
func (sol *SOLSession) deliver(operation byte, p []byte) (int, error) {
	delivered := 0
	var seq byte
	for attempt := 1; ; attempt++ {
		if seq == 0 {
			seq = sol.nextSequence()
		}
		answer, answered, err := sol.exchange(seq, operation, p[delivered:])
		if err != nil {
			return delivered, err
		}
		if answered {
			seq = 0
			accepted := min(answer.accepted, len(p)-delivered)
			delivered += accepted
			if delivered == len(p) && (len(p) > 0 || !answer.nack) {
				return delivered, nil
			}
			if accepted > 0 {
				attempt = 0
				continue
			}
		}
		if attempt >= solMaxAttempts {
			failed := ErrSOLDeliveryFailed{Undelivered: len(p) - delivered, Attempts: attempt, Cause: ErrSOLTimeout{}}
			if answered {
				failed.Cause = ErrSOLRefused{}
			}
			return delivered, failed
		}
		if answered {
			if err := sol.pause(solAckTimeout); err != nil {
				return delivered, err
			}
		}
	}
}

// nextSequence returns the sequence number of the next packet, and drops the
// answers to earlier ones. The caller holds writeMu.
func (sol *SOLSession) nextSequence() byte {
	for {
		select {
		case <-sol.answers:
			continue
		default:
		}
		break
	}
	sol.lastSeq = sol.lastSeq%solMaxSequence + 1
	return sol.lastSeq
}

// exchange sends one packet and waits for the BMC's answer to it. answered is
// false when none came in time; the error says the session failed or ended.
func (sol *SOLSession) exchange(seq, operation byte, p []byte) (answer solAnswer, answered bool, err error) {
	if err := sol.writePacket(seq, operation, p); err != nil {
		return solAnswer{}, false, err
	}
	timeout := time.NewTimer(solAckTimeout)
	defer timeout.Stop()
	for {
		select {
		case answer := <-sol.answers:
			if answer.seq == seq {
				return answer, true, nil
			}
		case <-timeout.C:
			return solAnswer{}, false, nil
		case <-sol.done:
			return solAnswer{}, false, ErrSOLSessionClosed{}
		case <-sol.loopDone:
			return solAnswer{}, false, ErrSOLSessionClosed{}
		}
	}
}

// pause waits for d, or returns ErrSOLSessionClosed when the session ends.
func (sol *SOLSession) pause(d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-sol.done:
		return ErrSOLSessionClosed{}
	case <-sol.loopDone:
		return ErrSOLSessionClosed{}
	}
}

// writePacket sends one SOL packet carrying p, refusing data past
// maxSOLWriteSize: the SOL character count is one byte, and an unbounded
// length would overflow the allocation size. The ACK fields are those of the
// last BMC packet, so the BMC knows its data was accepted.
func (sol *SOLSession) writePacket(seq, operation byte, p []byte) error {
	if len(p) > maxSOLWriteSize {
		return ErrSOLWriteTooLarge{Size: len(p), Max: maxSOLWriteSize}
	}
	solPacket := make([]byte, solHeaderSize+len(p))
	solPacket[0] = seq
	solPacket[1], solPacket[2] = sol.acknowledgement()
	solPacket[3] = operation
	copy(solPacket[solHeaderSize:], p)
	return sol.session.sendSOLMessage(solPacket)
}

// Deactivate sends the Deactivate Payload command to the BMC and stops
// the receive loop.
func (sol *SOLSession) Deactivate(ctx context.Context) error {
	if !sol.active.Swap(false) {
		return nil
	}
	defer sol.releasePin()

	// Signal the receive loop to stop, and wait for it to give the socket
	// back so the Deactivate Payload response below is read here, not
	// swallowed by the loop as a non-SOL datagram.
	close(sol.done)
	sol.waitLoop()
	sol.waitWriter()

	// Best-effort deactivate: skip if the underlying connection is gone.
	if sol.session.conn != nil && !sol.session.closed.Load() {
		// Build Deactivate Payload request data per IPMI 2.0 spec Table 24-4.
		// Deactivate must reference the same payload instance Activate used,
		// otherwise the BMC ignores the request and leaves the session
		// hanging until an idle timeout fires.
		deactivateData := make([]byte, 6)
		deactivateData[0] = payloadTypeSOL
		deactivateData[1] = sol.payloadInstance
		// bytes 2-5: reserved

		// A lost session must still free the payload.
		err := sol.session.deactivatePayload(deactivateData)
		var completion ErrCompletionCode
		if errors.As(err, &completion) && completion.Code == ccPayloadAlreadyDeactivated {
			// The BMC ended the payload before: there is nothing to free.
			err = nil
		}
		if err != nil {
			return ErrSOLDeactivateFailed{Cause: err}
		}
	}

	sol.logger.Info("bmc: SOL payload deactivated")
	return nil
}

// deactivatePayload sends Deactivate Payload and waits for the BMC's answer to
// it. The answer must belong to the session, carry the protection the session
// negotiated and be newer than what the console read before; every other packet
// is ignored until the session timeout.
func (s *rmcpSession) deactivatePayload(data []byte) error {
	s.exchangeMu.Lock()
	defer s.exchangeMu.Unlock()
	packet, err := s.wrapPayload(buildIPMIMessage(netFnApp, cmdDeactivatePayload, data))
	if err != nil {
		return err
	}
	deadline := time.Now().Add(s.timeout)
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
		return ErrUDPSend{Cause: err}
	}
	if _, err := s.conn.Write(packet); err != nil {
		s.lost.Store(true)
		return ErrUDPSend{Cause: err}
	}
	for {
		resp, err := s.readPacket(deadline)
		if err != nil {
			s.lost.Store(true)
			return err
		}
		payload, payloadType, err := s.acceptPacket(resp)
		if err != nil || payloadType != payloadTypeIPMI {
			s.logger.Debug("bmc: packet is not the answer to Deactivate Payload", "payload_type", payloadType, "error", err)
			continue
		}
		_, err = commandAnswer(payload, cmdDeactivatePayload, netFnApp)
		var completion ErrCompletionCode
		if err != nil && !errors.As(err, &completion) {
			s.logger.Debug("bmc: answer to another command", "error", err)
			continue
		}
		s.noteAnswer(err)
		return err
	}
}

// solLoopWake is how often waitLoop ends the read of the receive loop.
const solLoopWake = 10 * time.Millisecond

// waitLoop returns once the receive loop has returned. It ends the loop's
// current read, which otherwise lasts for the session timeout. The loop can set
// the deadline of one more read after that, so waitLoop repeats until it ends.
func (sol *SOLSession) waitLoop() {
	if sol.loopDone == nil {
		return
	}
	conn := sol.session.conn
	wake := time.NewTicker(solLoopWake)
	defer wake.Stop()
	for {
		if conn != nil {
			// The error is of a closed socket, whose read has ended.
			_ = conn.SetReadDeadline(time.Now())
		}
		select {
		case <-sol.loopDone:
			return
		case <-wake.C:
		}
	}
}

// waitWriter returns once no write runs. The BMC drops a packet that arrives
// after its successor, so the last packet of a write has to leave before
// Deactivate Payload gets its number. The caller has closed done, which ends a
// write that waits, and has cleared active, which refuses a later one.
func (sol *SOLSession) waitWriter() {
	sol.logger.Debug("bmc: SOL close waits for the writer")
	sol.writeMu.Lock()
	sol.logger.Debug("bmc: SOL writer has ended")
	sol.writeMu.Unlock()
}

// Close deactivates the SOL payload and cleans up resources.
func (sol *SOLSession) Close() error {
	return sol.Deactivate(context.Background())
}

// wrapSOLPayload wraps a SOL data packet in an RMCP+ session envelope with
// encryption and integrity, using payloadTypeSOL instead of payloadTypeIPMI.
func (s *rmcpSession) wrapSOLPayload(solData []byte) ([]byte, error) {
	seqNum := s.clientSeqNum.Add(1)

	var payload []byte
	var payloadType byte = payloadTypeSOL
	confidential := s.cryptoAlgo != cryptoAlgoNone

	if confidential {
		encrypted, err := s.encryptPayload(solData)
		if err != nil {
			return nil, err
		}
		payload = encrypted
		payloadType |= 0x80 // Set encrypted bit
	} else {
		payload = solData
	}

	if s.integrityAlgo != integrityAlgoNone {
		payloadType |= 0x40 // Set authenticated bit
	}

	// Build RMCP+ session header (same layout as wrapPayload).
	headerLen := 4 + 1 + 1 + 4 + 4 + 2
	packetLen := headerLen + len(payload)

	var integrityPad []byte
	if s.integrityAlgo != integrityAlgoNone {
		dataLen := 1 + 1 + 4 + 4 + 2 + len(payload) + 2
		padLen := (4 - (dataLen % 4)) % 4
		integrityPad = make([]byte, padLen+2)
		for i := 0; i < padLen; i++ {
			integrityPad[i] = 0xFF
		}
		integrityPad[padLen] = byte(padLen)
		integrityPad[padLen+1] = 0x07

		authCodeLen := s.integrityHMACTruncLen()
		packetLen += len(integrityPad) + authCodeLen
	}

	packet := make([]byte, 0, packetLen)

	// RMCP header.
	packet = append(packet, rmcpVersion, rmcpReserved, rmcpSeqNum, rmcpClassIPMI)

	// IPMI 2.0 session header.
	packet = append(packet, authTypeRMCPPlus)
	packet = append(packet, payloadType)

	sidBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(sidBuf, s.bmcSessionID)
	packet = append(packet, sidBuf...)

	seqBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(seqBuf, seqNum)
	packet = append(packet, seqBuf...)

	lenBuf := make([]byte, 2)
	binary.LittleEndian.PutUint16(lenBuf, uint16(len(payload)))
	packet = append(packet, lenBuf...)

	packet = append(packet, payload...)

	// Integrity.
	if s.integrityAlgo != integrityAlgoNone {
		packet = append(packet, integrityPad...)
		authCode := s.computeIntegrity(packet[4:])
		packet = append(packet, authCode...)
	}

	return packet, nil
}

// rebindForSOL re-dials the session's UDP socket to a new remote port. The
// IPMI 2.0 spec lets the BMC advertise a separate UDP port for SOL data
// payloads in the Activate Payload response (Table 24-3 bytes 8-9). On
// hardware where that port differs from the RMCP+ session port (623), keeping
// the original socket means SOL packets sent to the new port are silently
// dropped -- receiveLoop sees nothing and the operator concludes "SOL is
// broken" while ipmitool (which DOES rebind) works fine on the same BMC.
//
// The session ID, sequence numbers, and crypto state are independent of the
// UDP 5-tuple -- they're encoded in the RMCP+ header -- so re-dialing to the
// new port preserves the active session without re-handshaking.
//
// The swap runs under exchangeMu: another operation on the shared client
// may be inside Send on the same session, and the socket must not be
// replaced or closed underneath its write-then-read.
func (s *rmcpSession) rebindForSOL(newPort uint16) error {
	s.exchangeMu.Lock()
	defer s.exchangeMu.Unlock()
	if s.conn == nil {
		return ErrSessionClosed{}
	}
	currentRemote, ok := s.conn.RemoteAddr().(*net.UDPAddr)
	if !ok || currentRemote == nil {
		return ErrUDPSend{Cause: ErrSessionClosed{}}
	}
	// No-op if the BMC advertised the same port we're already on.
	if uint16(currentRemote.Port) == newPort {
		return nil
	}

	newRemote := &net.UDPAddr{
		IP:   currentRemote.IP,
		Port: int(newPort),
		Zone: currentRemote.Zone,
	}

	newConn, err := net.DialUDP("udp", nil, newRemote)
	if err != nil {
		return ErrUDPSend{Cause: err}
	}

	// Swap the conn: close the old, install the new. exchangeMu excludes
	// any in-flight Send, and rebindForSOL runs during ActivateSOL --
	// before the SOL receive loop exists -- so no reader is on the old
	// socket when it closes.
	old := s.conn
	s.conn = newConn
	_ = old.Close()

	s.logger.Info("bmc: SOL UDP socket rebound",
		slog.String("old_remote", currentRemote.String()),
		slog.String("new_remote", newRemote.String()))
	return nil
}

// sendSOLMessage sends a SOL data packet over the encrypted RMCP+ session. The
// writer and the receive loop both send; the packets leave in the order of
// their session sequence numbers, because the BMC drops one that is late.
func (s *rmcpSession) sendSOLMessage(solData []byte) error {
	if s.conn == nil {
		return ErrSessionClosed{}
	}
	if s.closed.Load() {
		return ErrSessionClosed{}
	}

	s.solSendMu.Lock()
	defer s.solSendMu.Unlock()
	packet, err := s.wrapSOLPayload(solData)
	if err != nil {
		return err
	}

	s.logger.Debug("bmc: SOL send", "packet_len", len(packet))

	if err := s.conn.SetWriteDeadline(time.Now().Add(s.timeout)); err != nil {
		return ErrUDPSend{Cause: err}
	}
	_, err = s.conn.Write(packet)
	if err != nil {
		return ErrUDPSend{Cause: err}
	}

	return nil
}

// receiveSOLMessage reads an RMCP+ message and returns the decrypted payload
// and its payload type. This is used by the SOL receive loop to demux SOL
// packets from IPMI responses on the shared UDP connection.
func (s *rmcpSession) receiveSOLMessage() ([]byte, byte, error) {
	if s.conn == nil {
		return nil, 0, ErrSessionClosed{}
	}
	if s.closed.Load() {
		return nil, 0, ErrSessionClosed{}
	}

	resp, err := s.readPacket(time.Now().Add(s.timeout))
	if err != nil {
		return nil, 0, err
	}
	return s.acceptPacket(resp)
}

// readPacket reads one datagram of the connection before deadline.
func (s *rmcpSession) readPacket(deadline time.Time) ([]byte, error) {
	if err := s.conn.SetReadDeadline(deadline); err != nil {
		return nil, ErrUDPRecv{Cause: err}
	}
	buf := make([]byte, maxUDPRecvSize)
	n, err := s.conn.Read(buf)
	if err != nil {
		return nil, ErrUDPRecv{Cause: err}
	}
	return buf[:n], nil
}

// acceptPacket opens a packet of the other end and refuses one that is not
// newer than the last it took. Each end numbers the packets of a session in
// order, so an answer that the network held back or delivered twice cannot pass
// for the answer to later input, whose 4-bit sequence number comes round again.
func (s *rmcpSession) acceptPacket(resp []byte) ([]byte, byte, error) {
	payload, payloadType, err := s.openPacket(resp)
	if err != nil {
		return nil, 0, err
	}
	// The difference is signed, so the order survives the wrap of the number.
	// Number 0 is for packets outside a session.
	seq := binary.LittleEndian.Uint32(resp[10:14])
	if seq == 0 || (s.inboundSeq != 0 && int32(seq-s.inboundSeq) <= 0) {
		return nil, 0, ErrSOLStalePacket{Sequence: seq}
	}
	s.inboundSeq = seq
	return payload, payloadType, nil
}

// openPacket returns the decrypted payload and the payload type of a packet.
// The packet must have the session ID and the protection the session
// negotiated: one of another session is ErrSOLSessionMismatch, and one without
// the negotiated integrity or confidentiality is ErrSOLProtectionMismatch.
func (s *rmcpSession) openPacket(resp []byte) ([]byte, byte, error) {
	if len(resp) < 16 {
		return nil, 0, ErrPacketTooShort{Expected: 16, Actual: len(resp)}
	}

	if resp[0] != rmcpVersion || resp[3] != rmcpClassIPMI {
		return nil, 0, ErrPacketTooShort{Expected: 16, Actual: len(resp)}
	}

	rawPayloadType := resp[5]
	payloadType := rawPayloadType & 0x3F
	isEncrypted := rawPayloadType&0x80 != 0
	isAuthenticated := rawPayloadType&0x40 != 0

	payloadLen := binary.LittleEndian.Uint16(resp[14:16])
	payloadStart := 16
	payloadEnd := payloadStart + int(payloadLen)

	// What the session negotiated decides, never the flags of the packet.
	wantAuthenticated := s.integrityAlgo != integrityAlgoNone
	wantEncrypted := s.cryptoAlgo != cryptoAlgoNone
	if resp[4] != authTypeRMCPPlus || isAuthenticated != wantAuthenticated || isEncrypted != wantEncrypted {
		return nil, 0, ErrSOLProtectionMismatch{Authenticated: isAuthenticated, Encrypted: isEncrypted}
	}
	if got := binary.LittleEndian.Uint32(resp[6:10]); got != s.clientSessionID {
		return nil, 0, ErrSOLSessionMismatch{SessionID: got}
	}

	if payloadEnd > len(resp) {
		return nil, 0, ErrPacketTooShort{Expected: payloadEnd, Actual: len(resp)}
	}

	if wantAuthenticated {
		if err := s.verifyResponseIntegrity(resp, payloadEnd); err != nil {
			return nil, 0, err
		}
	}

	payload := resp[payloadStart:payloadEnd]

	if wantEncrypted {
		decrypted, err := s.decryptPayload(payload)
		if err != nil {
			return nil, 0, err
		}
		payload = decrypted
	}

	return payload, payloadType, nil
}
