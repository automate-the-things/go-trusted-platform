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

// Package kubeupgrade decides whether a tenant cluster may move to a new
// Kubernetes minor.
//
// The upstream version-skew policy is held as data in Rules. CheckControlPlane
// and CheckNodes apply it to the versions the platform has on record, and
// refuse with a *SkewError before anything changes. The rule table is in
// docs/kubernetes-upgrade/engineering.md.
//
// Only this file is built without the kubernetes tag. The package links no
// Kubernetes module.
package kubeupgrade
