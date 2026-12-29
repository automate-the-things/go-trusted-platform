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

// Package kubedns decides the names of a tenant cluster's DNS zone (SPEC row
// kubernetes-dns): the Service records of the Kubernetes DNS specification,
// schema version 1.1.0, under svc.<zone>. The zone name is a parameter.
//
// The records are derived from the platform's own service state, the exposure
// kind, the service addresses and the ready instances. The package reads no
// Kubernetes object and links no Kubernetes module. It is compiled only under
// the shared `kubernetes` build tag; without the tag only Built, which is then
// false, and the error types remain.
package kubedns
