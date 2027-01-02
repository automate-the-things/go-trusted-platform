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

package bmc

import "time"

// DiscoverMACsReplyWindow is the longest a MAC address discovery takes to
// answer: the BMC is asked for each network interface in turn
// (docs/bmc/api.md). The daemon holds the reply open this long, and a client
// waits this long for it.
const DiscoverMACsReplyWindow = 15 * time.Minute
