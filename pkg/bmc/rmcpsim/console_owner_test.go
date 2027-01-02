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
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/internal/rmcpwire"
)

const (
	ownerSession = 0x0A
	otherSession = 0x0B
)

var (
	consoleK1 = bytes.Repeat([]byte{0x11}, 20)
	consoleK2 = bytes.Repeat([]byte{0x22}, 20)
)

// params are the parameters of one end of the session id.
func params(id uint32) rmcpwire.Params {
	return rmcpwire.Params{
		CryptoAlgo: bmc.CryptoAlgoAESCBC128, IntegrityAlgo: bmc.IntegrityAlgoHMACSHA256_128,
		LocalID: id, PeerID: id, K1: consoleK1, K2: consoleK2,
	}
}

// consoleSim is a simulator with two sessions signed in and no socket, and the
// client's end of each. An end numbers its packets for as long as it lives.
type consoleSim struct {
	*Simulator
	clients map[uint32]rmcpwire.Envelope
}

func newConsoleSim(t *testing.T) *consoleSim {
	t.Helper()
	// The FIPS build refuses HMAC-SHA1, and a password under 14 bytes as an HMAC key.
	sim, err := New(Options{Addr: "127.0.0.1:0", Username: "admin", Password: "rmcpsim-password"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	clients := make(map[uint32]rmcpwire.Envelope)
	for _, id := range []uint32{ownerSession, otherSession} {
		sim.sessions[id] = &session{bmcSessionID: id, clientSessionID: id, envelope: rmcpwire.NewEnvelope(params(id))}
		clients[id] = rmcpwire.NewEnvelope(params(id))
	}
	return &consoleSim{Simulator: sim, clients: clients}
}

// reply opens an answer of the simulator to the session.
func reply(t *testing.T, sim *consoleSim, sessionID uint32, packet []byte) []byte {
	t.Helper()
	if packet == nil {
		return nil
	}
	plain, _, err := sim.clients[sessionID].Open(packet)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return plain
}

// commandPacket is one App command from client.
func commandPacket(t *testing.T, client rmcpwire.Envelope, cmd byte) []byte {
	t.Helper()
	packet, err := client.WrapIPMI(
		[]byte{0x20, bmc.NetFnApp << 2, 0, 0x81, 0, cmd, rmcpwire.PayloadTypeSOL, 1, 0, 0, 0, 0, 0})
	if err != nil {
		t.Fatalf("WrapIPMI: %v", err)
	}
	return packet
}

// typedPacket is one console packet from client.
func typedPacket(t *testing.T, client rmcpwire.Envelope, seq byte, chars string) []byte {
	t.Helper()
	packet, err := client.WrapSOL(append([]byte{seq, 0, 0, 0}, chars...))
	if err != nil {
		t.Fatalf("WrapSOL: %v", err)
	}
	return packet
}

// command sends one App command on the session and returns its completion code.
func command(t *testing.T, sim *consoleSim, sessionID uint32, cmd byte) byte {
	t.Helper()
	answer := reply(t, sim, sessionID, sim.handlePacket(commandPacket(t, sim.clients[sessionID], cmd)))
	if len(answer) < 7 {
		t.Fatalf("command %#x was answered with %x", cmd, answer)
	}
	return answer[6]
}

// typed sends one console packet on the session and returns the answer to it.
func typed(t *testing.T, sim *consoleSim, sessionID uint32, seq byte, chars string) []byte {
	t.Helper()
	return reply(t, sim, sessionID, sim.handlePacket(typedPacket(t, sim.clients[sessionID], seq, chars)))
}

// A packet that names the owner's session, but does not carry its protection,
// changes nothing: the session ID goes over the network in the clear.
func TestConsole_TakesOnlyProtectedPackets(t *testing.T) {
	for _, forgery := range []struct {
		name   string
		change func(*rmcpwire.Params)
	}{
		{"no protection", func(p *rmcpwire.Params) {
			p.CryptoAlgo, p.IntegrityAlgo = bmc.CryptoAlgoNone, bmc.IntegrityAlgoNone
		}},
		{"no integrity", func(p *rmcpwire.Params) { p.IntegrityAlgo = bmc.IntegrityAlgoNone }},
		{"no confidentiality", func(p *rmcpwire.Params) { p.CryptoAlgo = bmc.CryptoAlgoNone }},
		{"wrong integrity key", func(p *rmcpwire.Params) { p.K1 = consoleK2 }},
		{"unknown session", func(p *rmcpwire.Params) { p.PeerID = otherSession + 1 }},
	} {
		t.Run(forgery.name, func(t *testing.T) {
			p := params(ownerSession)
			forgery.change(&p)
			// Its numbers stay ahead of the owner's, so that none of its
			// packets is refused for being old.
			forged := rmcpwire.NewEnvelope(p)

			sim := newConsoleSim(t)
			if got := sim.handlePacket(commandPacket(t, forged, rmcpwire.CmdActivatePayload)); got != nil || sim.console.active {
				t.Fatalf("Activate Payload was answered with %x, console active %t", got, sim.console.active)
			}
			if code := command(t, sim, ownerSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
				t.Fatalf("Activate Payload of the owner = %#x", code)
			}
			for _, packet := range [][]byte{
				commandPacket(t, forged, rmcpwire.CmdDeactivatePayload),
				commandPacket(t, forged, bmc.CmdCloseSession),
				typedPacket(t, forged, 1, "evil"),
			} {
				if got := sim.handlePacket(packet); got != nil {
					t.Errorf("packet %x was answered with %x", packet, got)
				}
			}
			// The console and its session are as they were.
			if got := typed(t, sim, ownerSession, 1, "x"); string(got) != string([]byte{1, 1, 1, 0, 'x'}) {
				t.Errorf("the owner's first packet was answered with %x", got)
			}
		})
	}
}

// openSession is an Open Session Request of the client for the three algorithms.
func openSession(clientID uint32, authAlgo, integrityAlgo, cryptoAlgo byte) []byte {
	open := make([]byte, 32)
	binary.LittleEndian.PutUint32(open[4:8], clientID)
	open[12], open[20], open[28] = authAlgo, integrityAlgo, cryptoAlgo
	return bmc.BuildRMCPPlusUnauthPacket(bmc.PayloadTypeOpenSessionReq, 0, 0, open)
}

func TestOpenSession_TakesOnlyProtectedSuites(t *testing.T) {
	const (
		clientID  = 0x0C
		none      = 0
		unknown   = 0x3F
		sha256    = bmc.AuthAlgoHMACSHA256
		integrity = bmc.IntegrityAlgoHMACSHA256_128
		aes       = bmc.CryptoAlgoAESCBC128
	)
	for _, tc := range []struct {
		name                    string
		auth, integrity, crypto byte
		want                    byte
	}{
		{"nothing protected", none, none, none, rmcpStatusInvalidAuth},
		{"no authentication", none, integrity, aes, rmcpStatusInvalidAuth},
		{"no integrity", sha256, none, aes, rmcpStatusInvalidIntegrity},
		{"no confidentiality", sha256, integrity, none, rmcpStatusInvalidConfidentiality},
		{"authentication alone", sha256, none, none, rmcpStatusInvalidIntegrity},
		{"unknown authentication", unknown, integrity, aes, rmcpStatusInvalidAuth},
		{"unknown integrity", sha256, unknown, aes, rmcpStatusInvalidIntegrity},
		{"unknown confidentiality", sha256, integrity, unknown, rmcpStatusInvalidConfidentiality},
		{"protected", sha256, integrity, aes, rmcpStatusOK},
		{"protected with SHA-1", bmc.AuthAlgoHMACSHA1, bmc.IntegrityAlgoHMACSHA1_96, aes, sha1AuthStatus},
		{"SHA-1 authentication", bmc.AuthAlgoHMACSHA1, integrity, aes, sha1AuthStatus},
		{"SHA-1 integrity", sha256, bmc.IntegrityAlgoHMACSHA1_96, aes, sha1IntegrityStatus},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := newConsoleSim(t)
			before := len(sim.sessions)
			answer, err := bmc.ExtractUnauthPayload(
				sim.handlePacket(openSession(clientID, tc.auth, tc.integrity, tc.crypto)), bmc.PayloadTypeOpenSessionResp)
			if err != nil {
				t.Fatalf("Open Session was not answered: %v", err)
			}
			if answer[1] != tc.want || binary.LittleEndian.Uint32(answer[4:8]) != clientID {
				t.Errorf("Open Session was answered with %x, want status %#x for client %#x", answer, tc.want, clientID)
			}
			want := 0
			if tc.want == rmcpStatusOK {
				want = 1
			}
			if got := len(sim.sessions) - before; got != want || sim.sessionCounter.Load() != uint32(want) {
				t.Errorf("the request left %d sessions after %d IDs, want %d", got, sim.sessionCounter.Load(), want)
			}
		})
	}
}

// The keys of a session exist after RAKP Message 1, but only the code of RAKP
// Message 3 proves that the client has the password.
func TestConsole_NeedsAnEstablishedSession(t *testing.T) {
	sim := newConsoleSim(t)
	const clientID = 0x0C
	if sim.handlePacket(openSession(clientID, bmc.AuthAlgoHMACSHA256, bmc.IntegrityAlgoHMACSHA256_128, bmc.CryptoAlgoAESCBC128)) == nil {
		t.Fatal("Open Session was not answered")
	}
	id := sim.sessionCounter.Load()
	sess := sim.sessions[id]

	refuse := func(step string, code []byte) {
		t.Helper()
		rakp3 := append(make([]byte, 8), code...)
		binary.LittleEndian.PutUint32(rakp3[4:8], id)
		answer, err := bmc.ExtractUnauthPayload(
			sim.handlePacket(bmc.BuildRMCPPlusUnauthPacket(bmc.PayloadTypeRAKP3, 0, 0, rakp3)), bmc.PayloadTypeRAKP4)
		if err != nil || answer[1] != rakpInvalidIntegrityCheck {
			t.Fatalf("%s: RAKP Message 3 was answered with %x, %v", step, answer, err)
		}
		p := params(id)
		p.K1, p.K2 = sess.k1, sess.k2
		if sess.k1 == nil {
			p.K1, p.K2 = consoleK1, consoleK2
		}
		if got := sim.handlePacket(commandPacket(t, rmcpwire.NewEnvelope(p), rmcpwire.CmdActivatePayload)); got != nil || sim.console.active {
			t.Fatalf("%s: Activate Payload was answered with %x, console active %t", step, got, sim.console.active)
		}
	}
	refuse("before RAKP Message 1", nil)

	rakp1 := make([]byte, 28, 33)
	binary.LittleEndian.PutUint32(rakp1[4:8], id)
	rakp1[24], rakp1[27] = bmc.RMCPPrivilegeAdministrator, 5
	rakp1 = append(rakp1, "admin"...)
	if sim.handlePacket(bmc.BuildRMCPPlusUnauthPacket(bmc.PayloadTypeRAKP1, 0, 0, rakp1)) == nil {
		t.Fatal("RAKP Message 1 was not answered")
	}
	refuse("no code", nil)
	refuse("wrong code", bytes.Repeat([]byte{0x33}, sha256.Size))
}

func TestConsole_BelongsToTheSessionThatActivatedIt(t *testing.T) {
	sim := newConsoleSim(t)
	if code := command(t, sim, ownerSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload = %#x", code)
	}
	if code := command(t, sim, otherSession, rmcpwire.CmdActivatePayload); code != ccPayloadActive {
		t.Errorf("Activate Payload of another session = %#x, want %#x", code, ccPayloadActive)
	}
	if got := typed(t, sim, otherSession, 1, "x"); got != nil {
		t.Errorf("another session's packet was answered with %x", got)
	}
	if code := command(t, sim, otherSession, rmcpwire.CmdDeactivatePayload); code != ccPayloadInactive {
		t.Errorf("Deactivate Payload of another session = %#x, want %#x", code, ccPayloadInactive)
	}
	// Another session's end leaves the console open.
	if code := command(t, sim, otherSession, bmc.CmdCloseSession); code != ccSuccess {
		t.Fatalf("Close Session = %#x", code)
	}
	if got := typed(t, sim, ownerSession, 1, "x"); string(got) != string([]byte{1, 1, 1, 0, 'x'}) {
		t.Errorf("the owner's packet was answered with %x", got)
	}
	if code := command(t, sim, ownerSession, rmcpwire.CmdDeactivatePayload); code != ccSuccess {
		t.Errorf("Deactivate Payload of the owner = %#x", code)
	}
}

// The network can deliver a packet again. A copy of an earlier Deactivate
// Payload does not end the console that the same session opened after it.
func TestConsole_TakesNoPacketTwice(t *testing.T) {
	sim := newConsoleSim(t)
	if code := command(t, sim, ownerSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload = %#x", code)
	}
	deactivate := commandPacket(t, sim.clients[ownerSession], rmcpwire.CmdDeactivatePayload)
	if answer := reply(t, sim, ownerSession, sim.handlePacket(bytes.Clone(deactivate))); len(answer) < 7 || answer[6] != ccSuccess {
		t.Fatalf("Deactivate Payload was answered with %x", answer)
	}
	if code := command(t, sim, ownerSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload again = %#x", code)
	}

	if got := sim.handlePacket(bytes.Clone(deactivate)); got != nil {
		t.Errorf("the copy of Deactivate Payload was answered with %x", got)
	}
	if got := typed(t, sim, ownerSession, 1, "x"); string(got) != string([]byte{1, 1, 1, 0, 'x'}) {
		t.Errorf("the later console answered its first packet with %x", got)
	}
}

func TestConsole_ReleasedWhenItsSessionCloses(t *testing.T) {
	sim := newConsoleSim(t)
	if code := command(t, sim, ownerSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload = %#x", code)
	}
	if code := command(t, sim, ownerSession, bmc.CmdCloseSession); code != ccSuccess {
		t.Fatalf("Close Session = %#x", code)
	}
	if code := command(t, sim, otherSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
		t.Errorf("Activate Payload after the owner's session closed = %#x", code)
	}
}

func TestConsole_ChecksTheSequence(t *testing.T) {
	sim := newConsoleSim(t)
	if code := command(t, sim, ownerSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload = %#x", code)
	}
	for i := range 2 * solMaxSequence {
		seq := byte(i%solMaxSequence + 1)
		first := typed(t, sim, ownerSession, seq, "x")
		if len(first) < 2 || first[1] != seq {
			t.Fatalf("packet %d was answered with %x", seq, first)
		}
		if again := typed(t, sim, ownerSession, seq, "x"); !bytes.Equal(again, first) {
			t.Fatalf("the copy of packet %d was answered with %x, want %x", seq, again, first)
		}
		for _, wrong := range []byte{0, seq + 2, solMaxSequence + 1} {
			if got := typed(t, sim, ownerSession, wrong, "x"); got != nil {
				t.Fatalf("packet %d after %d was answered with %x", wrong, seq, got)
			}
		}
	}
}

// acknowledged sends one console packet that acknowledges the output packet
// ack, and returns the answer to it.
func acknowledged(t *testing.T, sim *consoleSim, seq, ack, accepted byte, chars string) []byte {
	t.Helper()
	packet, err := sim.clients[ownerSession].WrapSOL(append([]byte{seq, ack, accepted, 0}, chars...))
	if err != nil {
		t.Fatalf("WrapSOL: %v", err)
	}
	return reply(t, sim, ownerSession, sim.handlePacket(packet))
}

func TestConsole_KeepsOutputUntilItIsAcknowledged(t *testing.T) {
	sim := newConsoleSim(t)
	if code := command(t, sim, ownerSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload = %#x", code)
	}
	for _, step := range []struct {
		name               string
		seq, ack, accepted byte
		chars              string
		want               string
	}{
		{"first input", 1, 0, 0, "abc", "\x01\x01\x03\x00abc"},
		{"input that acknowledges nothing", 2, 0, 0, "de", "\x01\x02\x02\x00abc"},
		{"acknowledgement of another packet", 0, 7, 3, "", ""},
		{"acknowledgement of no characters", 0, 1, 0, "", ""},
		{"acknowledgement of a part", 0, 1, 2, "", "\x02\x02\x02\x00cde"},
		{"late copy of an acknowledgement", 0, 1, 2, "", ""},
		{"input that acknowledges", 3, 2, 3, "f", "\x03\x03\x01\x00f"},
		{"acknowledgement of more than was sent", 0, 3, 200, "", ""},
		{"input after all output was taken", 4, 3, 1, "g", "\x04\x04\x01\x00g"},
	} {
		if got := acknowledged(t, sim, step.seq, step.ack, step.accepted, step.chars); string(got) != step.want {
			t.Fatalf("%s was answered with %q, want %q", step.name, got, step.want)
		}
	}
}

func TestConsole_RefusesInputWithoutRoomForItsEcho(t *testing.T) {
	sim := newConsoleSim(t)
	if code := command(t, sim, ownerSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload = %#x", code)
	}
	sim.console.output = bytes.Repeat([]byte("."), consoleOutputBytes-1)

	got := typed(t, sim, ownerSession, 1, "xy")
	if len(got) < solHeaderSize || got[1] != 1 || got[2] != 0 || got[3] != solNACK {
		t.Fatalf("input without room was answered with %x", got)
	}
	if len(sim.console.output) != consoleOutputBytes-1 {
		t.Errorf("%d bytes wait, want %d", len(sim.console.output), consoleOutputBytes-1)
	}
	// The next input comes with the acknowledgement that makes room for it.
	got = acknowledged(t, sim, 2, got[0], byte(len(got)-solHeaderSize), "xy")
	if len(got) < solHeaderSize || got[1] != 2 || got[2] != 2 || got[3] != 0 {
		t.Errorf("input with room was answered with %x", got)
	}
	if !bytes.HasSuffix(sim.console.output, []byte("xy")) {
		t.Error("the echo of the input does not wait for the client")
	}
}

func TestConsole_SendsUnacknowledgedOutputAgain(t *testing.T) {
	sim := newConsoleSim(t)
	if code := command(t, sim, ownerSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload = %#x", code)
	}
	if !sim.consoleDeadline().IsZero() {
		t.Error("a silent console has output to send again")
	}
	sim.requestClient = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}
	first := typed(t, sim, ownerSession, 1, "x")
	if sim.consoleDeadline().IsZero() {
		t.Fatal("unacknowledged output is never sent again")
	}
	packet, client := sim.resendConsole()
	if got := reply(t, sim, ownerSession, packet); !bytes.Equal(got, first) || client != sim.requestClient {
		t.Errorf("the output was sent again as %x to %v, want %x to %v", got, client, first, sim.requestClient)
	}
	acknowledged(t, sim, 0, first[0], 1, "")
	if packet, _ := sim.resendConsole(); packet != nil || !sim.consoleDeadline().IsZero() {
		t.Errorf("acknowledged output was sent again: %x", packet)
	}
}

// A packet out of sequence is dropped with its acknowledgement, so the output
// that waits is still sent again and a client that only reads gets all of it.
func TestConsole_PacketOutOfSequenceKeepsTheOutputComing(t *testing.T) {
	sim := newConsoleSim(t)
	if code := command(t, sim, ownerSession, rmcpwire.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload = %#x", code)
	}
	sim.requestClient = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}
	first := typed(t, sim, ownerSession, 1, "abc")
	if got := typed(t, sim, ownerSession, 2, "de"); len(got) < solHeaderSize || got[0] != first[0] {
		t.Fatalf("the second input was answered with %x, want output packet %d again", got, first[0])
	}

	if got := acknowledged(t, sim, 7, first[0], 3, "x"); got != nil {
		t.Errorf("the packet out of sequence was answered with %x", got)
	}
	if sim.consoleDeadline().IsZero() {
		t.Fatal("the output that waits is never sent again")
	}
	packet, _ := sim.resendConsole()
	if got := reply(t, sim, ownerSession, packet); string(got) != "\x01\x02\x02\x00abc" {
		t.Errorf("the output was sent again as %q", got)
	}
	if got := acknowledged(t, sim, 0, first[0], 3, ""); string(got) != "\x02\x02\x02\x00de" {
		t.Errorf("the acknowledgement was answered with %q, want the rest of the output", got)
	}
}
