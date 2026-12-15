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

//go:build !nbd

package main

import "github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/container"

// registerNBDFlags registers no flag in a binary built without the nbd tag
// (#2608): it has no export server, and the container refuses a manifest
// with a diskless-nbd node at start-up.
func registerNBDFlags() func() container.NBDConfig {
	return func() container.NBDConfig { return container.NBDConfig{} }
}
