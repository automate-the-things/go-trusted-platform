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

package jsonfile

import (
	"testing"
	"time"
)

func TestFilter_Matches(t *testing.T) {
	now := time.Now()
	e := Entry{Time: now, Level: "WARNING", Msg: "Disk Full", Service: "Storage"}
	cases := []struct {
		name   string
		filter Filter
		want   bool
	}{
		{"empty filter", Filter{}, true},
		{"service case-insensitive", Filter{Services: []string{"storage"}}, true},
		{"other service", Filter{Services: []string{"dns"}}, false},
		{"level at minimum", Filter{MinLevel: "warn"}, true},
		{"level below minimum", Filter{MinLevel: "CRITICAL"}, false},
		{"unknown min level ranks as info", Filter{MinLevel: "bogus"}, true},
		{"since before entry", Filter{Since: now.Add(-time.Second)}, true},
		{"since after entry", Filter{Since: now.Add(time.Second)}, false},
		{"until before entry", Filter{Until: now.Add(-time.Second)}, false},
		{"grep case-insensitive", Filter{Grep: "disk"}, true},
		{"grep miss", Filter{Grep: "network"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.filter.Matches(e); got != tc.want {
				t.Fatalf("Matches = %v, want %v", got, tc.want)
			}
		})
	}
}
