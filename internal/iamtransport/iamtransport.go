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

// Package iamtransport carries the daemon's statement of which IAM backend
// an IAM SDK client reaches to the REST IAM adapter, which reads it to
// report the backend-dependent IAM operations in the capabilities. It is
// internal to this module: it is no contract a Go integrator implements or
// configures.
package iamtransport

import (
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// Client is an IAM SDK client with its backend stated.
type Client struct {
	quicbaassdk.IAMClient
	// Embedded is true for the pinned in-process embedded transport and
	// false for a remote IAM service.
	Embedded bool
}

// State returns client with its backend stated: embedded is true for the
// pinned in-process embedded transport, false for a remote IAM service. A
// nil client stays nil.
func State(client quicbaassdk.IAMClient, embedded bool) quicbaassdk.IAMClient {
	if client == nil {
		return nil
	}
	return Client{IAMClient: client, Embedded: embedded}
}
