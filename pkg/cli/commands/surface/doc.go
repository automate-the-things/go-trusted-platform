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

// Package surface holds the public surface guards of platformctl
// (docs/public-surface/surfaces.yaml): its tests compare the command tree
// and the JSON shape of each printed result with the golden files in
// testdata. It has no code of its own; the guards live here, not in
// pkg/cli/commands, because make test runs this package.
package surface
