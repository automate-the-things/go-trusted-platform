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

package kms

import (
	"errors"
	"strings"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// Every hash algorithm of the API is read by its enum name and by its short
// name; the unspecified one names no algorithm and is refused.
func TestParseHashAlgorithm_EveryEnumName(t *testing.T) {
	for number, name := range platformv1.HashAlgorithm_name {
		want := platformv1.HashAlgorithm(number)
		short := strings.TrimPrefix(name, "HASH_ALGORITHM_")
		for _, value := range []string{name, strings.ToLower(name), short, strings.ToLower(short), strings.ReplaceAll(short, "_", "-")} {
			got, err := ParseHashAlgorithm(value)
			if want == platformv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED {
				var invalid ErrInvalidHashAlgorithm
				if !errors.As(err, &invalid) || invalid.Algorithm != value {
					t.Errorf("ParseHashAlgorithm(%q) err = %v, want ErrInvalidHashAlgorithm", value, err)
				}
				continue
			}
			if err != nil || HashAlgorithmToProto(got) != want {
				t.Errorf("ParseHashAlgorithm(%q) = %v, %v, want %v", value, got, err, want)
			}
		}
	}
}
