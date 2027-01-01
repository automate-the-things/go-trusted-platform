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

package quicbaas

import (
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// NewClientOverSDK returns a started Client over sdk, so an external test can
// fail a call below the Client's own error handling.
func NewClientOverSDK(sdk quicbaassdk.Client) *Client {
	c := &Client{config: &Config{RequestTimeout: time.Second}, sdk: sdk}
	c.started.Store(true)
	return c
}
