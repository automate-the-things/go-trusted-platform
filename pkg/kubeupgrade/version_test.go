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

//go:build kubernetes

package kubeupgrade

import (
	"strings"
	"testing"
)

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]Version{
		"1.37":    {Major: 1, Minor: 37},
		"v1.37":   {Major: 1, Minor: 37},
		"1.37.2":  {Major: 1, Minor: 37, Patch: 2},
		"v1.37.2": {Major: 1, Minor: 37, Patch: 2},
		"v1.37.0": {Major: 1, Minor: 37},
		"2.0":     {Major: 2},
	} {
		got, err := ParseVersion(in)
		if err != nil || got != want {
			t.Errorf("ParseVersion(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "v", "1", "v1", "1.", ".37", "1..2", "1.37.", "1.37.2.1",
		"V1.37", "vv1.37", " 1.37", "1.37 ", "1.37\n", "1.x", "latest",
		"+1.37", "1.+37", "1.-37", "1.037", "01.37", "1.37.02",
		"v1.37.2-rc.1", "v1.37.2+k3s1", "1.0x25", "1.3_7", "1.٣",
		"1.99999999999999999999",
	} {
		got, err := ParseVersion(in)
		if err == nil {
			t.Errorf("ParseVersion(%q) = %v; want it refused", in, got)
		}
		if got != (Version{}) {
			t.Errorf("ParseVersion(%q) returned %v with its error", in, got)
		}
	}

	ordered := []Version{{1, 9, 9}, {1, 36, 5}, {1, 37, 0}, {1, 37, 2}, {2, 0, 0}}
	for i, a := range ordered {
		for j, b := range ordered {
			if got := a.Less(b); got != (i < j) {
				t.Errorf("%v.Less(%v) = %v", a, b, got)
			}
		}
	}
	if got := (Version{1, 37, 2}).MinorOf(); got != (Version{1, 37, 0}) {
		t.Errorf("MinorOf = %v; want 1.37.0", got)
	}
}

func FuzzParseVersion(f *testing.F) {
	for _, in := range []string{"1.37", "v1.37.2", "1.037", "v1.37.2-rc.1", "", "1.99999999999999999999"} {
		f.Add(in)
	}
	f.Fuzz(func(t *testing.T, in string) {
		v, err := ParseVersion(in)
		if err != nil {
			if v != (Version{}) {
				t.Fatalf("ParseVersion(%q) returned %v with its error", in, v)
			}
			return
		}
		// An accepted text is the version's own text, less the optional v and
		// an omitted patch, so no two spellings hide behind one version.
		text := strings.TrimPrefix(in, "v")
		if text != v.String() && text+".0" != v.String() {
			t.Fatalf("ParseVersion(%q) = %v", in, v)
		}
	})
}
