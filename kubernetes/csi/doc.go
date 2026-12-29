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

// Package csi is the server of the platform's Container Storage Interface
// driver (SPEC row kubernetes-csi, CSI 1.14.0 in docs/reference/csi). It is a
// facade: it holds no storage, LUKS or key code. It serves the identity
// service on a Unix socket, and refuses the volumes the driver does not
// provide: one shared between nodes, a raw block device, and a copy of a
// snapshot or of another volume.
//
// Everything but this text is built with the `kubernetes` tag only.
package csi
