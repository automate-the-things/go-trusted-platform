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

// Package kubemap is the one table of how a Kubernetes kind or field maps to
// the platform (docs/kubernetes/architecture.md §6.3 and §7): `platformctl
// kube assess` classifies with it and `platformctl kube import` accepts only
// what it calls native, so the two cannot disagree.
//
// It reads generic documents (map[string]any) and links no Kubernetes module.
// It is pure standard library and carries no build tag: only the
// `kubernetes`-tagged command imports it, so other builds do not link it.
package kubemap
