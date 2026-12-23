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

// Package apisurface guards the exported API of the sdk/go module (SPEC row
// public-surface-stability, surface sdk-go, guard sdk-api-diff): every
// exported name of every importable package, with its signature, is written
// to testdata/exported_api.golden, and any difference from that file fails
// until the file is rewritten (make update-public-surface) in the same change,
// so each removed, changed or added name is a reviewed diff.
//
// After the freeze (frozen: true in docs/public-surface/surfaces.yaml) the
// API is also compared with testdata/exported_api.released.golden, the API of
// the last release: a removed or changed name of a stable surface then fails
// even with a rewritten golden file, and an added name passes.
package apisurface
