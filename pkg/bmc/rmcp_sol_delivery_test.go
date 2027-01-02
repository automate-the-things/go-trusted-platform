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
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// solPacketSent is one packet a scripted controller got from the console.
type solPacketSent struct {
	seq, op byte
	chars   string
}

// solScript answers the nth packet of the console, from 0: the accepted count
// and the status, or silence.
type solScript func(n int, p solPacketSent) (accepted, status byte, reply bool)

// scriptedController runs a SOL session against a controller that answers as
// script says. packets returns what the controller got so far.
func scriptedController(t *testing.T, script solScript) (sol *SOLSession, packets func() []solPacketSent) {
	t.Helper()
	var mu sync.Mutex
	var got []solPacketSent
	sol = solController(t, solOutputPackets, func(payload []byte, send func([]byte)) {
		p := solPacketSent{seq: payload[0], op: payload[3], chars: string(payload[solHeaderSize:])}
		mu.Lock()
		index := len(got)
		got = append(got, p)
		mu.Unlock()
		if accepted, status, reply := script(index, p); reply {
			send(solAnswerPacket(p.seq, accepted, status))
		}
	})
	return sol, func() []solPacketSent {
		mu.Lock()
		defer mu.Unlock()
		return append([]solPacketSent(nil), got...)
	}
}

// solController runs a SOL session, with room for output packets of output,
// against a controller that gives handle the payload of each packet.
func solController(t *testing.T, output int, handle func(payload []byte, send func([]byte))) *SOLSession {
	t.Helper()
	s, listener := loopbackSession(t, 200*time.Millisecond)
	sol := &SOLSession{
		session:  s,
		logger:   s.logger,
		output:   make(chan []byte, output),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		answers:  make(chan solAnswer, solMaxSequence),
	}
	sol.active.Store(true)
	go sol.receiveLoop()

	ended := make(chan struct{})
	go func() {
		defer close(ended)
		buf := make([]byte, maxUDPRecvSize)
		for {
			n, from, err := listener.ReadFromUDP(buf)
			if err != nil {
				return
			}
			payload, err := extractUnauthPayload(buf[:n], payloadTypeSOL)
			if err != nil {
				continue
			}
			handle(payload, func(packet []byte) { _, _ = listener.WriteToUDP(packet, from) })
		}
	}()
	t.Cleanup(func() {
		s.closed.Store(true)
		_ = sol.Close()
		_ = listener.Close()
		<-ended
	})
	return sol
}

func acceptAll(_ int, p solPacketSent) (byte, byte, bool) { return byte(len(p.chars)), 0, true }

func checkPackets(t *testing.T, got, want []solPacketSent) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("controller got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("packet %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// Sequence 0 only acknowledges and the field is 4 bits wide, so writes and
// breaks share the numbers 1 to 15.
func TestSOLSession_SequenceCyclesOneToFifteen(t *testing.T) {
	sol, packets := scriptedController(t, acceptAll)
	var want []solPacketSent
	for i := range 40 {
		seq := byte(i%solMaxSequence + 1)
		if i%4 == 3 {
			if err := sol.SendBreak(); err != nil {
				t.Fatalf("SendBreak %d: %v", i, err)
			}
			want = append(want, solPacketSent{seq: seq, op: solOpGenerateBreak})
			continue
		}
		if n, err := sol.Write([]byte("x")); n != 1 || err != nil {
			t.Fatalf("Write %d = %d, %v", i, n, err)
		}
		want = append(want, solPacketSent{seq: seq, chars: "x"})
	}
	checkPackets(t, packets(), want)
}

func TestSOLSession_Delivery(t *testing.T) {
	const input = "reboot"
	for _, tc := range []struct {
		name   string
		script solScript
		want   []solPacketSent
	}{
		{
			name: "a lost packet goes out again as it was",
			script: func(n int, p solPacketSent) (byte, byte, bool) {
				return byte(len(p.chars)), 0, n > 0
			},
			want: []solPacketSent{{seq: 1, chars: input}, {seq: 1, chars: input}},
		},
		{
			name: "what a partial answer left over follows under the next number",
			script: func(n int, p solPacketSent) (byte, byte, bool) {
				if n == 0 {
					return 2, 0, true
				}
				return byte(len(p.chars)), 0, true
			},
			want: []solPacketSent{{seq: 1, chars: input}, {seq: 2, chars: input[2:]}},
		},
		{
			name: "a NACK that took some characters",
			script: func(n int, p solPacketSent) (byte, byte, bool) {
				if n == 0 {
					return 4, solStatusNACK, true
				}
				return byte(len(p.chars)), 0, true
			},
			want: []solPacketSent{{seq: 1, chars: input}, {seq: 2, chars: input[4:]}},
		},
		{
			name: "a NACK that took nothing",
			script: func(n int, p solPacketSent) (byte, byte, bool) {
				if n == 0 {
					return 0, solStatusNACK | solStatusUnavailable, true
				}
				return byte(len(p.chars)), 0, true
			},
			want: []solPacketSent{{seq: 1, chars: input}, {seq: 2, chars: input}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sol, packets := scriptedController(t, tc.script)
			if n, err := sol.Write([]byte(input)); n != len(input) || err != nil {
				t.Fatalf("Write = %d, %v; want all of the input", n, err)
			}
			checkPackets(t, packets(), tc.want)
		})
	}
}

// The SDK sends up to 32 KiB in one message: every packet of it is
// acknowledged before the next, and the count is what the controller took.
func TestSOLSession_LongWriteStopsAtTheUndeliveredByte(t *testing.T) {
	input := bytes.Repeat([]byte("0123456789abcdef"), 2048)
	sol, packets := scriptedController(t, acceptAll)
	if n, err := sol.Write(input); n != len(input) || err != nil {
		t.Fatalf("Write = %d, %v; want %d", n, err, len(input))
	}
	var got []byte
	for _, p := range packets() {
		got = append(got, p.chars...)
	}
	if !bytes.Equal(got, input) {
		t.Fatalf("the controller got %d characters that differ from the %d sent", len(got), len(input))
	}

	for _, tc := range []struct {
		name  string
		reply bool
		cause error
	}{
		{"no answer", false, ErrSOLTimeout{}},
		{"refused", true, ErrSOLRefused{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sol, packets := scriptedController(t, func(n int, p solPacketSent) (byte, byte, bool) {
				if n == 0 {
					return acceptAll(n, p)
				}
				return 0, solStatusNACK, tc.reply
			})
			n, err := sol.Write(input[:maxSOLWriteSize+10])
			var failed ErrSOLDeliveryFailed
			if n != maxSOLWriteSize || !errors.As(err, &failed) || !errors.Is(err, tc.cause) {
				t.Fatalf("Write = %d, %v; want %d and ErrSOLDeliveryFailed of %v", n, err, maxSOLWriteSize, tc.cause)
			}
			if failed.Undelivered != 10 || failed.Attempts != solMaxAttempts {
				t.Errorf("error = %+v, want 10 characters after %d attempts", failed, solMaxAttempts)
			}
			if sent := len(packets()); sent != 1+solMaxAttempts {
				t.Errorf("controller got %d packets, want %d", sent, 1+solMaxAttempts)
			}
		})
	}
}

// The sequence number of a packet comes round every 15 packets, so an answer
// the network held back names the number of later input.
func TestSOLSession_DelayedAnswerDoesNotAckLaterInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		// delivered says that the delayed answer also arrived in time.
		delivered bool
	}{{"delivered twice", true}, {"delivered late", false}} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex // guards the three below
			var delayed, got []byte
			lost := false
			sol := solController(t, solOutputPackets, func(payload []byte, send func([]byte)) {
				mu.Lock()
				defer mu.Unlock()
				seq, chars := payload[0], payload[solHeaderSize:]
				if delayed == nil {
					delayed = solAnswerPacket(seq, 1, 0)
					if tc.delivered {
						send(delayed)
					} else {
						send(solAnswerPacket(seq, 1, 0))
					}
					got = append(got, chars...)
					return
				}
				if len(got) == solMaxSequence && !lost {
					// The network loses this packet, and delivers the
					// answer to the first one.
					lost = true
					send(delayed)
					return
				}
				got = append(got, chars...)
				send(solAnswerPacket(seq, byte(len(chars)), 0))
			})
			const input = "abcdefghijklmnopq"
			for i := range input {
				if n, err := sol.Write([]byte{input[i]}); n != 1 || err != nil {
					t.Fatalf("Write %d = %d, %v", i, n, err)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if string(got) != input {
				t.Fatalf("the controller took %q, want %q", got, input)
			}
		})
	}
}

// echoingController sends back what it gets, one packet of output at a time. It
// keeps a packet until the console acknowledges it, and sends it again.
type echoingController struct {
	mu       sync.Mutex
	pending  []byte
	inflight []byte
	seq      byte
}

func (c *echoingController) handle(payload []byte, send func([]byte)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inflight != nil && payload[1] == c.seq {
		c.inflight = nil
	}
	chars := payload[solHeaderSize:]
	c.pending = append(c.pending, chars...)
	if c.inflight == nil && len(c.pending) > 0 {
		c.seq = c.seq%solMaxSequence + 1
		c.inflight, c.pending = c.pending[:1:1], c.pending[1:]
	}
	if payload[0] != 0 || c.inflight != nil {
		c.send(payload[0], byte(len(chars)), send)
	}
}

// send sends the output in flight with the answer to packet seq, 0 for none.
func (c *echoingController) send(seq, accepted byte, send func([]byte)) {
	out := []byte{0, seq, accepted, 0}
	if c.inflight != nil {
		out[0] = c.seq
		out = append(out, c.inflight...)
	}
	send(buildRMCPPlusUnauthPacket(payloadTypeSOL, testSOLSessionID, solTestSequence.Add(1), out))
}

// The output of a controller that echoes fills up before the write that causes
// it has ended. The write still gets its answers, and no output is lost.
func TestSOLSession_FullOutputKeepsTheAnswersComing(t *testing.T) {
	const room = 4
	input := bytes.Repeat([]byte("0123456789abcdef"), room)
	controller := &echoingController{}
	resend := make(chan func([]byte), 1)
	sol := solController(t, room, func(payload []byte, send func([]byte)) {
		select {
		case resend <- send:
		default:
		}
		controller.handle(payload, send)
	})
	sol.maxChunk = 1
	if n, err := sol.Write(input); n != len(input) || err != nil {
		t.Fatalf("Write = %d, %v with nobody reading; want %d", n, err, len(input))
	}

	send := <-resend
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				controller.mu.Lock()
				if controller.inflight != nil {
					controller.send(0, 0, send)
				}
				controller.mu.Unlock()
			}
		}
	}()
	defer func() {
		close(stop)
		<-stopped
	}()
	var got []byte
	buf := make([]byte, 16)
	for len(got) < len(input) {
		n, err := sol.Read(buf)
		if err != nil {
			t.Fatalf("Read after %q: %v", got, err)
		}
		got = append(got, buf[:n]...)
	}
	if !bytes.Equal(got, input) {
		t.Fatalf("the reader got %q, want %q", got, input)
	}
}

func TestSOLSession_RefusedBreakIsAnError(t *testing.T) {
	sol, _ := scriptedController(t, func(int, solPacketSent) (byte, byte, bool) { return 0, solStatusNACK, true })
	if err := sol.SendBreak(); !errors.Is(err, ErrSOLRefused{}) {
		t.Fatalf("SendBreak = %v, want ErrSOLRefused", err)
	}
}

// A close must not wait out the retries of a write the controller ignores.
func TestSOLSession_CloseEndsAWaitingWrite(t *testing.T) {
	arrived := make(chan struct{}, solMaxAttempts)
	sol, _ := scriptedController(t, func(int, solPacketSent) (byte, byte, bool) {
		arrived <- struct{}{}
		return 0, 0, false
	})
	wrote := make(chan error, 1)
	go func() {
		_, err := sol.Write([]byte("x"))
		wrote <- err
	}()
	<-arrived
	// The session is gone, so the close has nothing to send.
	sol.session.closed.Store(true)
	if err := sol.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-wrote; !errors.As(err, new(ErrSOLSessionClosed)) {
		t.Fatalf("Write = %v, want ErrSOLSessionClosed", err)
	}
}

// Packets that do not carry the negotiated session or protection reach neither
// the reader nor the writer.
func TestSOLSession_ForeignPacketsAreIgnored(t *testing.T) {
	s, listener := loopbackSession(t, 200*time.Millisecond)
	s.integrityAlgo = integrityAlgoHMACSHA1_96
	s.cryptoAlgo = cryptoAlgoAESCBC128
	s.k1 = bytes.Repeat([]byte{0x11}, 20)
	s.k2 = bytes.Repeat([]byte{0x22}, 20)
	sol := &SOLSession{
		session:  s,
		logger:   s.logger,
		output:   make(chan []byte, 64),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
		answers:  make(chan solAnswer, solMaxSequence),
	}
	sol.active.Store(true)
	go sol.receiveLoop()
	console := s.conn.LocalAddr().(*net.UDPAddr)

	forged := []byte{1, 1, 1, solStatusDeactivating, 'e', 'v', 'i', 'l'}
	genuine, err := s.wrapSOLPayload([]byte{2, 0, 0, 0, 'o', 'k'})
	if err != nil {
		t.Fatalf("wrapSOLPayload: %v", err)
	}
	for _, packet := range [][]byte{
		buildRMCPPlusUnauthPacket(payloadTypeSOL, testSOLSessionID, 1, forged),
		solSessionPacket(testSOLSessionID + 1),
		genuine,
	} {
		if _, err := listener.WriteToUDP(packet, console); err != nil {
			t.Fatalf("WriteToUDP: %v", err)
		}
	}
	buf := make([]byte, 16)
	if n, err := sol.Read(buf); err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("Read = %q, %v; want only the genuine characters", buf[:n], err)
	}
	if len(sol.answers) != 0 {
		t.Error("a forged packet answered the writer")
	}
	s.closed.Store(true)
	if err := sol.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestSOLChunkSize(t *testing.T) {
	for _, tc := range []struct {
		inbound uint16
		want    int
	}{{0, maxSOLWriteSize}, {solHeaderSize, maxSOLWriteSize}, {5, 1}, {200, 196}, {259, 255}, {0xFFFF, 255}} {
		if got := solChunkSize(tc.inbound); got != tc.want {
			t.Errorf("solChunkSize(%d) = %d, want %d", tc.inbound, got, tc.want)
		}
	}
}
