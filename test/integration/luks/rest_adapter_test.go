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

//go:build integration

package luks

import (
	"testing"
	"time"
)

// TestRESTAdapterTimeoutCoversCallLimit checks that the SDK client does not
// end a slow key call before the 30 seconds the scenario gives it.
func TestRESTAdapterTimeoutCoversCallLimit(t *testing.T) {
	const callLimit = 30 * time.Second
	if got := NewRESTAdapter().options(nil).GetTimeout(); got < callLimit {
		t.Errorf("REST client timeout = %v, want at least %v", got, callLimit)
	}
}
