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

// releaseSharedServerHook stops the package's shared embedded server. The
// server lives in the raft-tagged shared_server_test.go, which sets the hook;
// in a build without the raft tag there is no shared server and it stays nil.
var releaseSharedServerHook func()

// releaseSharedServer stops the shared embedded server, if one is running,
// before a test starts an embedded server of its own: go-quicbaas v0.16.2
// runs one embedded go-qrdb node per process and refuses a second. The next
// newSharedTestClient boots a fresh shared server. It is defined here, with
// no build tag, because untagged tests call it.
func releaseSharedServer() {
	if releaseSharedServerHook != nil {
		releaseSharedServerHook()
	}
}
