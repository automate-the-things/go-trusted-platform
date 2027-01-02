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

package initrd

import (
	"bytes"
	"context"
	"crypto/fips140"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/mock"

	"github.com/jeremyhahn/go-trusted-platform/pkg/fips"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

// moduleModeChildEnv marks the child test binary inModuleMode starts.
const moduleModeChildEnv = "GTP_INITRD_MODULE_MODE_CHILD"

// inModuleMode reports whether the calling top-level test should run its body
// in this process. The Go cryptographic module reads GODEBUG=fips140 once, at
// program start, so the test runs again in a child test binary with the wanted
// mode; the parent fails when the child fails, and gets false.
func inModuleMode(t *testing.T, enabled bool) bool {
	t.Helper()
	if os.Getenv(moduleModeChildEnv) == "1" {
		if fips140.Enabled() != enabled {
			t.Fatalf("child: fips140.Enabled() = %v, want %v", fips140.Enabled(), enabled)
		}
		return true
	}
	mode := "off"
	if enabled {
		mode = "on"
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), moduleModeChildEnv+"=1", "GODEBUG=fips140="+mode)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s under GODEBUG=fips140=%s: %v\n%s", t.Name(), mode, err, out)
	}
	if bytes.Contains(out, []byte("no tests to run")) || !bytes.Contains(out, []byte("PASS")) {
		t.Fatalf("%s under GODEBUG=fips140=%s ran nothing:\n%s", t.Name(), mode, out)
	}
	return false
}

// assertKeyslotKDFs runs every initrd path that writes a keyslot and compares
// the KDF each one hands to the LUKS handler with want.
func assertKeyslotKDFs(t *testing.T, want string) {
	t.Helper()
	ctx := context.Background()
	password := []byte("module-mode-password")

	t.Run("format", func(t *testing.T) {
		p, luksMock := cov964aPlatform(t, nil, nil)
		var got *luks.FormatOptions
		luksMock.On("Format", mock.Anything, p.Config.RootDevice, password, mock.Anything).
			Run(func(args mock.Arguments) { got = args.Get(3).(*luks.FormatOptions) }).Return(nil)
		if err := cov964aManager(p).formatLUKSVolume(ctx, password); err != nil {
			t.Fatalf("formatLUKSVolume: %v", err)
		}
		if got.KDFType != want {
			t.Errorf("format KDF = %q, want %q", got.KDFType, want)
		}
	})

	tpmPCRSlot := luks.KeySlot{Index: 3, Type: luks.UnlockTPMPCR}
	strategies := map[string]struct {
		slots    []luks.KeySlot
		strategy func(p *Platform) UnlockStrategy
	}{
		"TPM without PCR": {nil, func(p *Platform) UnlockStrategy {
			return NewTPMNoPCRStrategy(p, logging.DefaultLogger())
		}},
		"TPM with PCR": {[]luks.KeySlot{tpmPCRSlot}, func(p *Platform) UnlockStrategy {
			p.TPM = &cov964bTPM{}
			return NewTPMPCRStrategy(p, logging.DefaultLogger())
		}},
		"FIDO2": {[]luks.KeySlot{cov964aFIDO2Slot}, func(p *Platform) UnlockStrategy {
			return NewFIDO2Strategy(p, logging.DefaultLogger())
		}},
	}
	for name, tt := range strategies {
		t.Run(name, func(t *testing.T) {
			fido := &cov964aFIDO2{credentialID: []byte("credential"), key: bytes.Repeat([]byte{0x5a}, 32)}
			p, luksMock := cov964aPlatform(t, &cov964aTPM{}, fido)
			cov964aFIDO2Tokens(p, luksMock)
			var got *luks.AddKeyOptions
			luksMock.On("AddKey", mock.Anything, p.Config.RootDevice, password, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { got = args.Get(4).(*luks.AddKeyOptions) }).Return(nil)
			if err := tt.strategy(p).Install(ctx, cov964aVolume(p, tt.slots...), password); err != nil {
				t.Fatalf("Install: %v", err)
			}
			if got.KDFType != want || got.Hash != fips.HashSHA256 {
				t.Errorf("add-key KDF/hash = %q/%q, want %q/%q", got.KDFType, got.Hash, want, fips.HashSHA256)
			}
		})
	}
}

// TestModuleMode_KeyslotsUsePBKDF2: the Go module's FIPS mode selects PBKDF2
// on a host whose kernel is not in FIPS mode (#4372).
func TestModuleMode_KeyslotsUsePBKDF2(t *testing.T) {
	if inModuleMode(t, true) {
		assertKeyslotKDFs(t, fips.KDFPBKDF2)
	}
}

// TestModuleMode_Off_KeyslotsFollowTheKernel: with the Go module out of FIPS
// mode the kernel of the host decides, argon2id outside its FIPS mode and
// PBKDF2 in it.
func TestModuleMode_Off_KeyslotsFollowTheKernel(t *testing.T) {
	if !inModuleMode(t, false) {
		return
	}
	if fips.IsEnabled() {
		assertKeyslotKDFs(t, fips.KDFPBKDF2)
		return
	}
	assertKeyslotKDFs(t, fips.KDFArgon2id)
}
