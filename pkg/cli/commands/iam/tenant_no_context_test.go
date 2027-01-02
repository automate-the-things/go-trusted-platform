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

package iam

import (
	"testing"
)

func TestRunTenantCreate_NoContext(t *testing.T) {
	err := runTenantCreate(noCtxFlags(), "t-1", "Test Tenant", 100, true)
	assertNoCtxErr(t, err)
}

func TestRunTenantGet_NoContext(t *testing.T) {
	err := runTenantGet(noCtxFlags(), "t-1")
	assertNoCtxErr(t, err)
}

func TestRunTenantList_NoContext(t *testing.T) {
	err := runTenantList(noCtxFlags(), 1, 50)
	assertNoCtxErr(t, err)
}

func TestRunTenantUpdate_NoContext(t *testing.T) {
	err := runTenantUpdate(noCtxFlags(), "t-1", "Updated", 200, true, false, false)
	assertNoCtxErr(t, err)
}

func TestRunTenantDelete_NoContext(t *testing.T) {
	err := runTenantDelete(noCtxFlags(), "t-1")
	assertNoCtxErr(t, err)
}
