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

package bmc

import (
	"testing"
	"time"
)

// A certificate counts as expired from the first moment after its end, so its
// day count is negative from then on and never the 0 of its last valid day.
func TestDaysRemaining_NegativeOnceExpired(t *testing.T) {
	now := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	tests := []struct {
		name string
		left time.Duration
		want int32
	}{
		{"ten days and an hour left", 10*day + time.Hour, 10},
		{"one hour left", time.Hour, 0},
		{"ends now", 0, 0},
		{"expired a second ago", -time.Second, -1},
		{"expired 23 hours ago", -23 * time.Hour, -1},
		{"expired a day ago", -day, -1},
		{"expired 36 hours ago", -36 * time.Hour, -1},
		{"expired two days ago", -2 * day, -2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := daysRemaining(now.Add(tt.left), now); got != tt.want {
				t.Errorf("daysRemaining = %d, want %d", got, tt.want)
			}
		})
	}
}
