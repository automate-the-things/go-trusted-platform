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
	"strings"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The parsers of the SDK service packages read every name of their enum in
// each form parseEnum takes: in any case, with and without the prefix. They
// refuse an empty, a blank and an unknown name, each with its own error.
func TestSharedParsersTakeTheNamesOfParseEnum(t *testing.T) {
	tests := []struct {
		name   string
		parse  func(string) (int32, error)
		values map[string]int32
		prefix string
		// unspecified tells whether the parser takes the name of the zero
		// value. A certificate can be revoked without a stated reason; a
		// record type and a hash algorithm must be named.
		unspecified bool
		refusal     func(input string) error
	}{
		{
			name:        "revocation reason",
			parse:       func(s string) (int32, error) { v, err := parseRevocationReason(s); return int32(v), err },
			values:      platformv1.RevocationReason_value,
			prefix:      "REVOCATION_REASON_",
			unspecified: true,
			refusal: func(s string) error {
				return &InvalidInputError{Field: "reason", Reason: "unknown revocation reason: " + s}
			},
		},
		{
			name:    "record type",
			parse:   func(s string) (int32, error) { v, err := parseRecordType(s); return int32(v), err },
			values:  platformv1.RecordType_value,
			prefix:  "RECORD_TYPE_",
			refusal: func(s string) error { return &InvalidRecordTypeError{Input: s} },
		},
		{
			name:   "hash algorithm",
			parse:  func(s string) (int32, error) { v, err := parseHashAlgorithm(s); return int32(v), err },
			values: platformv1.HashAlgorithm_value,
			prefix: "HASH_ALGORITHM_",
			refusal: func(s string) error {
				return &InvalidInputError{Field: "hashAlgorithm", Reason: "unknown hash algorithm: " + s}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			refuse := func(input string) {
				t.Helper()
				want := tt.refusal(input)
				if got, err := tt.parse(input); got != 0 || err == nil || err.Error() != want.Error() {
					t.Errorf("parse(%q) = %d, %v; want 0, %v", input, got, err, want)
				}
			}
			for full, value := range tt.values {
				short := strings.TrimPrefix(full, tt.prefix)
				mixed := short[:1] + strings.ToLower(short[1:])
				for _, input := range []string{
					full, strings.ToLower(full), tt.prefix + strings.ToLower(short),
					short, strings.ToLower(short), mixed,
				} {
					if value == 0 && !tt.unspecified {
						refuse(input)
						continue
					}
					if got, err := tt.parse(input); err != nil || got != value {
						t.Errorf("parse(%q) = %d, %v; want %d", input, got, err, value)
					}
				}
			}
			for _, input := range []string{"", " ", "\t", "bogus", tt.prefix, tt.prefix + "BOGUS"} {
				refuse(input)
			}
		})
	}
}
