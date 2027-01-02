// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"testing"
)

func TestCov964aUnlockedWith(t *testing.T) {
	m := &initrdManager{}
	if got := m.UnlockedWith(); got != "" {
		t.Errorf("UnlockedWith before unlock = %q, want empty", got)
	}
	m.unlockedWith = "TPM-NoPCR"
	if got := m.UnlockedWith(); got != "TPM-NoPCR" {
		t.Errorf("UnlockedWith = %q, want TPM-NoPCR", got)
	}
}

func TestCov964aManagerClose(t *testing.T) {
	t.Run("no handlers", func(t *testing.T) {
		p, _ := cov964aPlatform(t, nil, nil)
		if err := cov964aManager(p).Close(); err != nil {
			t.Errorf("Close = %v, want nil", err)
		}
	})

	t.Run("both handlers closed", func(t *testing.T) {
		tpm, fido := &cov964aTPM{}, &cov964aFIDO2{}
		p, _ := cov964aPlatform(t, tpm, fido)
		if err := cov964aManager(p).Close(); err != nil {
			t.Errorf("Close = %v, want nil", err)
		}
		if tpm.closeCalls != 1 || fido.closeCalls != 1 {
			t.Errorf("close calls tpm=%d fido2=%d, want 1 each", tpm.closeCalls, fido.closeCalls)
		}
	})

	t.Run("close errors are logged not returned", func(t *testing.T) {
		tpm := &cov964aTPM{closeErr: &cov964aError{op: "tpm close"}}
		fido := &cov964aFIDO2{closeErr: &cov964aError{op: "fido2 close"}}
		p, _ := cov964aPlatform(t, tpm, fido)
		if err := cov964aManager(p).Close(); err != nil {
			t.Errorf("Close = %v, want nil", err)
		}
		if tpm.closeCalls != 1 || fido.closeCalls != 1 {
			t.Errorf("close calls tpm=%d fido2=%d, want 1 each", tpm.closeCalls, fido.closeCalls)
		}
	})
}
