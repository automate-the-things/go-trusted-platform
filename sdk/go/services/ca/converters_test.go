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

package ca

import (
	"strings"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// Every reason of the API is read by its enum name and by its short name.
func TestParseRevocationReason_EveryEnumName(t *testing.T) {
	for number, name := range platformv1.RevocationReason_name {
		want := platformv1.RevocationReason(number)
		short := strings.TrimPrefix(name, "REVOCATION_REASON_")
		for _, value := range []string{name, short, strings.ToLower(short), strings.ReplaceAll(short, "_", "-")} {
			got, ok := ParseRevocationReason(value)
			if !ok || RevocationReasonToProto(got) != want {
				t.Errorf("ParseRevocationReason(%q) = %v, %v, want %v", value, got, ok, want)
			}
		}
		if got := RevocationReasonToProto(RevocationReasonFromProto(want)); got != want {
			t.Errorf("%v comes back as %v", want, got)
		}
	}
}

func TestParseRevocationReason_UserFacingNames(t *testing.T) {
	for name, want := range StringToRevocationReason {
		if got, ok := ParseRevocationReason(" " + strings.ToUpper(name) + " "); !ok || got != want {
			t.Errorf("ParseRevocationReason(%q) = %v, %v, want %v", name, got, ok, want)
		}
	}
	if got, ok := ParseRevocationReason(""); !ok || got != RevocationReasonUnspecified {
		t.Errorf("ParseRevocationReason(\"\") = %v, %v, want unspecified, true", got, ok)
	}
	for _, value := range []string{"boredom", "REVOCATION_REASON_"} {
		if _, ok := ParseRevocationReason(value); ok {
			t.Errorf("ParseRevocationReason(%q) is accepted", value)
		}
	}
}
