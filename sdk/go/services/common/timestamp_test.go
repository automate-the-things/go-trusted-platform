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

package common

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTimestampToTime_Nil(t *testing.T) {
	if got := TimestampToTime(nil); !got.IsZero() {
		t.Errorf("expected zero time, got %v", got)
	}
}

func TestTimestampToTime_NonNil(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	got := TimestampToTime(timestamppb.New(now))
	if !got.Equal(now) {
		t.Errorf("got %v, want %v", got, now)
	}
}
