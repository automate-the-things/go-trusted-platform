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
	"encoding/binary"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

const (
	ownerSession = 0x0A
	otherSession = 0x0B
)

var (
	consoleK1 = bytes.Repeat([]byte{0x11}, 20)
	consoleK2 = bytes.Repeat([]byte{0x22}, 20)
)

// consoleSim returns a simulator with two sessions signed in and no socket.
func consoleSim(t *testing.T) *Simulator {
	t.Helper()
	sim, err := New(Options{Addr: "127.0.0.1:0", Username: "admin", Password: "test-password"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, id := range []uint32{ownerSession, otherSession} {
		sim.sessions[id] = &session{
			bmcSessionID: id, clientSessionID: id, authAlgo: bmc.AuthAlgoHMACSHA1, k1: consoleK1, k2: consoleK2,
		}
	}
	return sim
}

// reply decrypts an answer of the simulator.
func reply(t *testing.T, packet []byte) []byte {
	t.Helper()
	if packet == nil {
		return nil
	}
	end := 16 + int(binary.LittleEndian.Uint16(packet[14:16]))
	plain, err := bmc.DecryptSessionPayload(bmc.CryptoAlgoAESCBC128, consoleK2, packet[16:end])
	if err != nil {
		t.Fatalf("DecryptSessionPayload: %v", err)
	}
	return plain
}

// command sends one App command on the session and returns its completion code.
func command(t *testing.T, sim *Simulator, sessionID uint32, cmd byte) byte {
	t.Helper()
	msg := []byte{0x20, bmc.NetFnApp << 2, 0, 0x81, 0, cmd, bmc.PayloadTypeSOL, 1, 0, 0, 0, 0, 0}
	packet, err := bmc.WrapSessionPayload(bmc.CryptoAlgoAESCBC128, bmc.IntegrityAlgoHMACSHA1_96,
		sessionID, consoleK1, consoleK2, msg, slog.Default())
	if err != nil {
		t.Fatalf("WrapSessionPayload: %v", err)
	}
	return reply(t, sim.handleIPMI(packet, true, true))[6]
}

// typed sends one console packet on the session and returns the answer to it.
func typed(t *testing.T, sim *Simulator, sessionID uint32, seq byte, chars string) []byte {
	t.Helper()
	packet, err := bmc.WrapSOLSessionPayload(bmc.CryptoAlgoAESCBC128, bmc.IntegrityAlgoHMACSHA1_96,
		sessionID, consoleK1, consoleK2, append([]byte{seq, 0, 0, 0}, chars...))
	if err != nil {
		t.Fatalf("WrapSOLSessionPayload: %v", err)
	}
	return reply(t, sim.handleSOL(packet, true, true))
}

func TestConsole_BelongsToTheSessionThatActivatedIt(t *testing.T) {
	sim := consoleSim(t)
	if code := command(t, sim, ownerSession, bmc.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload = %#x", code)
	}
	if code := command(t, sim, otherSession, bmc.CmdActivatePayload); code != ccPayloadActive {
		t.Errorf("Activate Payload of another session = %#x, want %#x", code, ccPayloadActive)
	}
	if got := typed(t, sim, otherSession, 1, "x"); got != nil {
		t.Errorf("another session's packet was answered with %x", got)
	}
	if code := command(t, sim, otherSession, bmc.CmdDeactivatePayload); code != ccPayloadInactive {
		t.Errorf("Deactivate Payload of another session = %#x, want %#x", code, ccPayloadInactive)
	}
	// Another session's end leaves the console open.
	if code := command(t, sim, otherSession, bmc.CmdCloseSession); code != ccSuccess {
		t.Fatalf("Close Session = %#x", code)
	}
	if got := typed(t, sim, ownerSession, 1, "x"); string(got) != string([]byte{1, 1, 1, 0, 'x'}) {
		t.Errorf("the owner's packet was answered with %x", got)
	}
	if code := command(t, sim, ownerSession, bmc.CmdDeactivatePayload); code != ccSuccess {
		t.Errorf("Deactivate Payload of the owner = %#x", code)
	}
}

func TestConsole_ReleasedWhenItsSessionCloses(t *testing.T) {
	sim := consoleSim(t)
	if code := command(t, sim, ownerSession, bmc.CmdActivatePayload); code != ccSuccess {
		t.Fatalf("Activate Payload = %#x", code)
	}
	if code := command(t, sim, ownerSession, bmc.CmdCloseSession); code != ccSuccess {
		t.Fatalf("Close Session = %#x", code)
	}
	if code := command(t, sim, otherSession, bmc.CmdActivatePayload); code != ccSuccess {
		t.Errorf("Activate Payload after the owner's session closed = %#x", code)
	}
}

func TestConsole_ChecksTheSequence(t *testing.T) {
	sim := consoleSim(t)
	if code := command(t, sim, ownerSession, bmc.CmdActivatePayload); code != ccSuccess {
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
