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

package fips

import (
	"errors"
	"strings"
	"testing"
)

// Outside FIPS mode sha1 reaches the LUKS digest check. Its refusal must not
// tell the operator that sha1 is FIPS-approved.
func TestValidateLUKSFormatDigest_ClaimsNoApproval(t *testing.T) {
	for _, hash := range []string{HashSHA1, HashSHA384} {
		t.Run(hash, func(t *testing.T) {
			err := ValidateLUKSFormatDigest(hash)
			var unsupported ErrHashUnsupportedByLUKS
			if !errors.As(err, &unsupported) {
				t.Fatalf("ValidateLUKSFormatDigest(%q) = %v, want ErrHashUnsupportedByLUKS", hash, err)
			}
			if unsupported.Hash != hash || !strings.Contains(err.Error(), "not usable as a LUKS2 keyslot digest") {
				t.Errorf("error %q does not name %q and the LUKS limit", err, hash)
			}
			if strings.Contains(err.Error(), "approved") {
				t.Errorf("error %q makes a claim about FIPS approval", err)
			}
		})
	}
}
