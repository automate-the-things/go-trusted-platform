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

package mcp

import (
	"context"
	"math"
	"testing"
	"time"
)

// fido2WaitRecorder reports the timeout each wait for an authenticator carries.
type fido2WaitRecorder struct {
	*mockServiceProvider
	*phase35StubProvider
	record func(value interface{})
}

func (p *fido2WaitRecorder) FIDO2WaitDevice(_ context.Context, timeout time.Duration) (interface{}, error) {
	p.record(timeout)
	return map[string]string{"id": "key1"}, nil
}

func TestFIDO2WaitDeviceNumberArguments(t *testing.T) {
	runNumberArgCases(t, func(record func(interface{})) *ToolRegistry {
		return NewToolRegistry(&fido2WaitRecorder{newMockServiceProvider(), &phase35StubProvider{}, record}, newTestLogger())
	}, []numberArgCase{
		{tool: "platform_fido2_wait_device", arg: "timeout_seconds", above: float64(math.MaxInt32 + 1), decimal: "7s", missing: "0s"},
	})
}
