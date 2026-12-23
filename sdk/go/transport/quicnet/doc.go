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

// Package quicnet builds the QUIC listener and dialer a plugin unit uses to
// talk to its peers (SPEC row sdk-quic-transport).
//
// Both sides run TLS 1.3 with mutual certificate authentication anchored to
// the deployment's CA pool, and negotiate only the hybrid post-quantum key
// exchange X25519MLKEM768; a peer offering only classical groups fails the
// handshake.
//
// The listener protects itself before any TLS work is done:
//
//   - RetryAboveRate: once new connection attempts across the listener
//     exceed this rate per second, each further attempt must first complete
//     a QUIC Retry (source address validation, RFC 9000 section 8.1.2).
//   - PerSourceRate / PerSourceBurst: a token bucket per source IP (an
//     IPv6 source is its /64), kept in an LRU-bounded table; an attempt
//     from a source over its budget is refused with ErrSourceRateLimited
//     before the handshake starts.
//   - PerPrefixRate / PerPrefixBurst: a token bucket per aggregated prefix
//     (PrefixBits4, default /24; PrefixBits6, default /48), checked after
//     the source's; an attempt from a prefix over its budget is refused
//     with ErrPrefixRateLimited before the handshake starts.
//   - Disable0RTT: the listener never accepts 0-RTT data, and the dialer
//     never sends it. 0-RTT is on in the zero-value Config: early data can
//     be replayed by an attacker, and Accept returns a connection before
//     its handshake completes. A caller whose first request is not
//     idempotent should set Disable0RTT or wait on HandshakeComplete().
package quicnet
