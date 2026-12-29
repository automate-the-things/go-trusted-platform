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

// Package kubecluster holds the tenant's Kubernetes cluster (SPEC row
// kubernetes-cluster): what a tenant asks for, what the platform reports of
// it, and the rule that its control plane needs at least three control nodes.
// It is not the platform's own Raft cluster, which is package cluster.
//
// Everything but this comment is compiled only under the shared `kubernetes`
// build tag; without the tag the package exists and is empty. The package
// imports no Kubernetes module.
package kubecluster
