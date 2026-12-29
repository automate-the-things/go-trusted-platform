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

package nodeimage

import (
	"errors"
	"testing"
)

func TestParseMinor(t *testing.T) {
	for in, want := range map[string]Minor{"1.36": OldestMinor, "1.38": 38, "1.0": 0, "1.100": 100} {
		got, err := ParseMinor(in)
		if err != nil || got != want {
			t.Errorf("ParseMinor(%q) = %v, %v, want %v", in, got, err, want)
		}
		if got.String() != in {
			t.Errorf("ParseMinor(%q).String() = %q", in, got)
		}
	}
	for _, in := range []string{"", "1", "1.", "36", "v1.36", "2.36", "1.36.0", "1.036", "1.+36", "1.-1", " 1.36", "1.36 ", "1.x", "1.99999999999"} {
		_, err := ParseMinor(in)
		var me *MinorError
		if !errors.As(err, &me) || me.Value != in {
			t.Errorf("ParseMinor(%q) = %v, want a MinorError naming it", in, err)
		}
	}
}
