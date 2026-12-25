// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// Dual-licensed under AGPL-3.0 or a commercial license.

package attestation

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	tfw "github.com/jeremyhahn/trusted-firmware/sdk/go"
)

// renderFrame writes a parsed frame back at the offsets of the wire layout,
// without the reserved tail. Every field is appended at its full parsed width
// and checked to end where the next one starts, so a field parsed too short
// or too long is reported rather than padded or cut to fit.
func renderFrame(t *testing.T, f *frame) []byte {
	t.Helper()
	out := make([]byte, 0, offFrameEnd)
	put := func(name string, field []byte, end int) {
		t.Helper()
		out = append(out, field...)
		if len(out) != end {
			t.Fatalf("%s ends at offset %d, want %d", name, len(out), end)
		}
	}
	put("version", []byte{f.version}, offFrameNonce)
	put("nonce", f.nonce, offFrameDevice)
	put("device id", f.deviceID, offFrameFWHash)
	put("firmware hash", f.fwHash, offFrameBoot)
	put("boot count", binary.LittleEndian.AppendUint32(nil, f.bootCount), offFrameUptime)
	put("uptime", binary.LittleEndian.AppendUint32(nil, f.uptimeMs), offFrameAlg)
	put("algorithm", []byte{f.algorithm}, offFrameSig)
	put("signature", f.signature, offFrameEnd)
	return out
}

// FuzzParseFrame holds the parser to its whole contract for any input: only
// the length and the version byte can refuse a frame, and an accepted frame
// says exactly what the device sent, in memory the caller cannot reach.
func FuzzParseFrame(f *testing.F) {
	valid := defaultFrame(attestNonce(0x42))
	wrongVersion := defaultFrame(attestNonce(0x42))
	wrongVersion[offFrameVersion] = frameVersion + 1

	f.Add(valid)
	f.Add(make([]byte, tfw.EvidenceLen))
	f.Add([]byte{})
	f.Add(valid[:tfw.EvidenceLen-1])
	f.Add(append(bytes.Clone(valid), 0))
	f.Add(wrongVersion)

	f.Fuzz(func(t *testing.T, data []byte) {
		// The fuzzing engine forbids changing its input, so the parser is
		// given a copy that the aliasing check below may overwrite.
		raw := bytes.Clone(data)
		got, err := parseFrame(raw)
		if !bytes.Equal(raw, data) {
			t.Fatalf("parseFrame changed its input: %x, want %x", raw, data)
		}

		if len(data) != tfw.EvidenceLen {
			var lengthErr ErrEvidenceLength
			if !errors.As(err, &lengthErr) {
				t.Fatalf("%d bytes: error %v, want ErrEvidenceLength", len(data), err)
			}
			if want := (ErrEvidenceLength{Got: len(data), Want: tfw.EvidenceLen}); lengthErr != want {
				t.Fatalf("length error %+v, want %+v", lengthErr, want)
			}
			if got != nil {
				t.Fatalf("a refused length returned a frame: %+v", got)
			}
			return
		}
		if data[offFrameVersion] != frameVersion {
			var versionErr ErrEvidenceVersion
			if !errors.As(err, &versionErr) {
				t.Fatalf("version %d: error %v, want ErrEvidenceVersion", data[offFrameVersion], err)
			}
			if want := (ErrEvidenceVersion{Got: data[offFrameVersion], Want: frameVersion}); versionErr != want {
				t.Fatalf("version error %+v, want %+v", versionErr, want)
			}
			if got != nil {
				t.Fatalf("a refused version returned a frame: %+v", got)
			}
			return
		}

		if err != nil {
			t.Fatalf("a well-formed frame was refused: %v", err)
		}
		if got == nil {
			t.Fatal("a well-formed frame returned neither a frame nor an error")
		}
		if out := renderFrame(t, got); !bytes.Equal(out, data[:offFrameEnd]) {
			t.Fatalf("the frame reads back as %x, want %x", out, data[:offFrameEnd])
		}

		for i := range raw {
			raw[i] ^= 0xFF
		}
		if out := renderFrame(t, got); !bytes.Equal(out, data[:offFrameEnd]) {
			t.Fatalf("changing the input changed the frame: %x, want %x", out, data[:offFrameEnd])
		}
	})
}
