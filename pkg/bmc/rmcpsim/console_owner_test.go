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

// consoleSim returns a simulator with two sessions signed in and no socket.
func consoleSim(t *testing.T) *Simulator {
	t.Helper()
	// The FIPS build refuses HMAC-SHA1, and a password under 14 bytes as an HMAC key.
	sim, err := New(Options{Addr: "127.0.0.1:0", Username: "admin", Password: "rmcpsim-password"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, id := range []uint32{ownerSession, otherSession} {
		sim.sessions[id] = &session{bmcSessionID: id, clientSessionID: id, envelope: rmcpwire.NewEnvelope(params(id))}
	}
	return sim
}

// reply opens an answer of the simulator to the session.
func reply(t *testing.T, sessionID uint32, packet []byte) []byte {
	t.Helper()
	if packet == nil {
		return nil
	}
	plain, _, err := rmcpwire.NewEnvelope(params(sessionID)).Open(packet)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return plain
}

// commandPacket is one App command in the envelope p describes.
func commandPacket(t *testing.T, p rmcpwire.Params, cmd byte) []byte {
	t.Helper()
	packet, err := rmcpwire.NewEnvelope(p).WrapIPMI(
		[]byte{0x20, bmc.NetFnApp << 2, 0, 0x81, 0, cmd, rmcpwire.PayloadTypeSOL, 1, 0, 0, 0, 0, 0})
	if err != nil {
		t.Fatalf("WrapIPMI: %v", err)
	}
	return packet
}

// typedPacket is one console packet in the envelope p describes.
func typedPacket(t *testing.T, p rmcpwire.Params, seq byte, chars string) []byte {
	t.Helper()
	packet, err := rmcpwire.NewEnvelope(p).WrapSOL(append([]byte{seq, 0, 0, 0}, chars...))
	if err != nil {
		t.Fatalf("WrapSOL: %v", err)
	}
	return packet
}

// command sends one App command on the session and returns its completion code.
func command(t *testing.T, sim *Simulator, sessionID uint32, cmd byte) byte {
	t.Helper()
	answer := reply(t, sessionID, sim.handlePacket(commandPacket(t, params(sessionID), cmd)))
	if len(answer) < 7 {
		t.Fatalf("command %#x was answered with %x", cmd, answer)
	}
	return answer[6]
}

// typed sends one console packet on the session and returns the answer to it.
func typed(t *testing.T, sim *Simulator, sessionID uint32, seq byte, chars string) []byte {
	t.Helper()
	return reply(t, sessionID, sim.handlePacket(typedPacket(t, params(sessionID), seq, chars)))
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
			forged := params(ownerSession)
			forgery.change(&forged)

			sim := consoleSim(t)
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

// The keys of a session exist after RAKP Message 1, but only the code of RAKP
// Message 3 proves that the client has the password.
func TestConsole_NeedsAnEstablishedSession(t *testing.T) {
	sim := consoleSim(t)
	const clientID = 0x0C
	open := make([]byte, 32)
	binary.LittleEndian.PutUint32(open[4:8], clientID)
	open[12], open[20], open[28] = bmc.AuthAlgoHMACSHA256, bmc.IntegrityAlgoHMACSHA256_128, bmc.CryptoAlgoAESCBC128
	if sim.handlePacket(bmc.BuildRMCPPlusUnauthPacket(bmc.PayloadTypeOpenSessionReq, 0, 0, open)) == nil {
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
		if got := sim.handlePacket(commandPacket(t, p, rmcpwire.CmdActivatePayload)); got != nil || sim.console.active {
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
	sim := consoleSim(t)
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

func TestConsole_ReleasedWhenItsSessionCloses(t *testing.T) {
	sim := consoleSim(t)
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
	sim := consoleSim(t)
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
