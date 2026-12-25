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

// Package nbd is the boot server's NBD-over-TLS export server for
// diskless-nbd nodes (#689). A node attaches its root as a block device
// exported over the NBD fixed-newstyle protocol; TLS is mandatory, the
// client authenticates with its IDevID certificate verified against the
// platform anchor, and the export is chosen by that verified identity
// alone. Attach is the node's side of the same negotiation. The design is
// in docs/bootstrap/architecture.md and the contract in
// docs/bootstrap/engineering.md §2.
//
// Every other file of the package is built only with the nbd build tag
// (#2608): a binary built without it holds no NBD code, and the code that
// would reach NBD refuses with disklessroot.ErrNBDNotBuilt instead. This file
// is untagged so the package still exists, empty, in a build without the tag.
package nbd
