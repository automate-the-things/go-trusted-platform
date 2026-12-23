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

// Package unit is the host side a system-tenant plugin unit runs under
// (SPEC row plugin-host-for-agent).
//
// A unit is started with a Grant: the unit's name, the tenant it runs in
// (always the system tenant), the listen addresses it may hold and the
// store namespace its durable state lives in. A Host built from the grant
// and the system tenant's key-value client is the unit's only way to bind a
// listener or to reach the store:
//
//   - Listen, ListenPacket and ListenQUIC bind an address the grant names,
//     such as an anycast service address the node carries, and refuse any
//     other address with ErrAddressNotGranted before a socket is opened.
//     A grant names IP literals and ports; a host name, a wildcard address
//     the grant does not name, or port 0 is refused.
//   - State reads and writes entities in the system tenant's store, under
//     the grant's namespace only, with linearizable, synchronous writes, so
//     a unit that restarts reads back what it wrote before.
//   - RateLimit, when the grant sets it, is the stack's pre-authentication
//     rate limit (quicnet.PreAuthLimit) per client address and per
//     aggregated prefix on every listener the unit binds: a TCP connection,
//     a UDP datagram or a QUIC connection attempt over its source's or its
//     prefix's budget is refused inside the Host before the unit sees it.
//     A negative, NaN or infinite rate or a prefix length out of range is
//     refused by New with ErrInvalidGrant.
package unit
