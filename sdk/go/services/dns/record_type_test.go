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

package dns

import (
	"strings"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// Every record type is read by its mnemonic and by its enum name, in any case.
func TestParseRecordType_EveryType(t *testing.T) {
	for number, name := range platformv1.RecordType_name {
		want := platformv1.RecordType(number)
		if want == platformv1.RecordType_RECORD_TYPE_UNSPECIFIED {
			continue
		}
		mnemonic := strings.TrimPrefix(name, "RECORD_TYPE_")
		for _, value := range []string{name, strings.ToLower(name), mnemonic, strings.ToLower(mnemonic)} {
			if got, ok := ParseRecordType(value); !ok || got != want {
				t.Errorf("ParseRecordType(%q) = %v, %v, want %v", value, got, ok, want)
			}
		}
	}
}

func TestParseRecordType_EmptyIsUnspecified(t *testing.T) {
	if got, ok := ParseRecordType(""); !ok || got != platformv1.RecordType_RECORD_TYPE_UNSPECIFIED {
		t.Errorf("ParseRecordType(\"\") = %v, %v, want unspecified, true", got, ok)
	}
}

func TestParseRecordType_Refused(t *testing.T) {
	for _, value := range []string{"BOGUS", "UNSPECIFIED", "unspecified", "RECORD_TYPE_UNSPECIFIED", "RECORD_TYPE_", " A"} {
		if got, ok := ParseRecordType(value); ok || got != platformv1.RecordType_RECORD_TYPE_UNSPECIFIED {
			t.Errorf("ParseRecordType(%q) = %v, %v, want unspecified, false", value, got, ok)
		}
	}
}
