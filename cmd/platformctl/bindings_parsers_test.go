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

package main

import (
	"errors"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The bindings read a name with the parser of the CLI, so a spelling the
// CLI accepts works here too.
func TestBindingParsers_AcceptTheNamesOfTheCLI(t *testing.T) {
	for input, want := range map[string]platformv1.RevocationReason{
		"key-compromise":     platformv1.RevocationReason_REVOCATION_REASON_KEY_COMPROMISE,
		"keycompromise":      platformv1.RevocationReason_REVOCATION_REASON_KEY_COMPROMISE,
		"hold":               platformv1.RevocationReason_REVOCATION_REASON_CERTIFICATE_HOLD,
		"cessation":          platformv1.RevocationReason_REVOCATION_REASON_CESSATION_OF_OPERATION,
		"privilegewithdrawn": platformv1.RevocationReason_REVOCATION_REASON_PRIVILEGE_WITHDRAWN,
		"unspecified":        platformv1.RevocationReason_REVOCATION_REASON_UNSPECIFIED,
	} {
		if got, err := parseRevocationReason(input); err != nil || got != want {
			t.Errorf("parseRevocationReason(%q) = %v, %v, want %v", input, got, err, want)
		}
	}
	for input, want := range map[string]platformv1.HashAlgorithm{
		"sha-256":  platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256,
		"sha3-256": platformv1.HashAlgorithm_HASH_ALGORITHM_SHA3_256,
		"SHA3512":  platformv1.HashAlgorithm_HASH_ALGORITHM_SHA3_512,
	} {
		if got, err := parseHashAlgorithm(input); err != nil || got != want {
			t.Errorf("parseHashAlgorithm(%q) = %v, %v, want %v", input, got, err, want)
		}
	}
}

// A value that names no record type, and a missing one, is refused.
func TestBindingParsers_RefuseWhatNamesNothing(t *testing.T) {
	for _, input := range []string{"", "UNSPECIFIED", "RECORD_TYPE_UNSPECIFIED", "RECORD_TYPE_"} {
		var refused *InvalidRecordTypeError
		if _, err := parseRecordType(input); !errors.As(err, &refused) || refused.Input != input {
			t.Errorf("parseRecordType(%q) err = %v, want *InvalidRecordTypeError", input, err)
		}
	}
	for _, input := range []string{"", " ", "boredom", "REVOCATION_REASON_"} {
		if _, err := parseRevocationReason(input); !cov964InputField(err, "reason") {
			t.Errorf("parseRevocationReason(%q) err = %v, want *InvalidInputError", input, err)
		}
	}
	for _, input := range []string{"", "UNSPECIFIED", "HASH_ALGORITHM_UNSPECIFIED", "HASH_ALGORITHM_"} {
		if _, err := parseHashAlgorithm(input); !cov964InputField(err, "hashAlgorithm") {
			t.Errorf("parseHashAlgorithm(%q) err = %v, want *InvalidInputError", input, err)
		}
	}
}
