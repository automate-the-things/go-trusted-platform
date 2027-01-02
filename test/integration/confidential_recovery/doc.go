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

// Package confidential_recovery drives real platformd processes through the
// recovery of a node whose barrier is sealed under a Shamir quorum.
//
// Each test owns its node: the platformd process, its data directory, its
// configuration, its ports and its software TPM. The init gate of a sealed node
// listens on one fixed loopback address, so the tests of this package run one
// after the other, and no other sealed node may run on the host at the same
// time.
package confidential_recovery
