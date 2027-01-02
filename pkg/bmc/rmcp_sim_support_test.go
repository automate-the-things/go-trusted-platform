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

package bmc_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/internal/rmcpwire"
)

// A message that WrapSessionPayload wraps is one the session's other end
// takes, and DecryptSessionPayload reads it with the confidentiality key alone.
func TestSessionPayload_RoundTrip(t *testing.T) {
	const clientSessionID = 0x01020304
	k1, k2 := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	message := []byte{0x81, 0x1C, 0x63, 0x20, 0x00, 0x01, 0x00, 0xDF}

	packet, err := bmc.WrapSessionPayload(bmc.CryptoAlgoAESCBC128, bmc.IntegrityAlgoHMACSHA256_128,
		clientSessionID, k1, k2, message, nil)
	if err != nil {
		t.Fatalf("WrapSessionPayload: %v", err)
	}
	if got := binary.LittleEndian.Uint32(packet[6:10]); got != clientSessionID {
		t.Errorf("the packet names session %#x, want %#x", got, clientSessionID)
	}
	if bytes.Contains(packet, message) {
		t.Error("the packet carries the message in the clear")
	}

	const header = 16
	sealed := packet[header : header+int(binary.LittleEndian.Uint16(packet[14:16]))]
	opened, err := bmc.DecryptSessionPayload(bmc.CryptoAlgoAESCBC128, k2, sealed)
	if err != nil || !bytes.Equal(opened, message) {
		t.Errorf("DecryptSessionPayload = %x, %v; want %x", opened, err, message)
	}

	client := rmcpwire.NewEnvelope(rmcpwire.Params{
		CryptoAlgo: bmc.CryptoAlgoAESCBC128, IntegrityAlgo: bmc.IntegrityAlgoHMACSHA256_128,
		LocalID: clientSessionID, K1: k1, K2: k2,
	})
	got, payloadType, err := client.Open(packet)
	if err != nil || payloadType != bmc.PayloadTypeIPMI || !bytes.Equal(got, message) {
		t.Errorf("Open = %x, type %#x, %v; want %x of type %#x", got, payloadType, err, message, bmc.PayloadTypeIPMI)
	}
}
