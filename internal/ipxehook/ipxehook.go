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

// Package ipxehook lets the tests of other packages reach the listen seam of
// pkg/ipxe without making it part of that package's public API.
package ipxehook

import "net"

// SetListeners makes every ipxe.Server built from serverConfig, which must be
// an *ipxe.ServerConfig, bind its HTTP socket with listen and its TFTP socket
// with listenPacket. pkg/ipxe assigns it when it is initialized. Only tests
// call it, before they build a server from the config.
var SetListeners func(
	serverConfig any,
	listen func(network, address string) (net.Listener, error),
	listenPacket func(network, address string) (net.PacketConn, error),
)
