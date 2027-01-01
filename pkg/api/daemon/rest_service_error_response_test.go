// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.

package daemon

import (
	"testing"
	"time"
)

func TestCoverageFinalErrorResponse(t *testing.T) {
	t.Parallel()
	resp := ErrorResponse{
		Error:     "test error",
		Code:      500,
		Timestamp: time.Now(),
	}
	if resp.Error != "test error" {
		t.Errorf("Error = %q", resp.Error)
	}
	if resp.Code != 500 {
		t.Errorf("Code = %d", resp.Code)
	}
}
