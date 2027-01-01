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

package vtpm

import "context"

// testTenant is the tenant that owns what the tests of this package create.
const testTenant = "tenant-a"

// tenantCtx returns the context of a call of testTenant.
func tenantCtx() context.Context {
	return ContextWithTenant(context.Background(), testTenant)
}
