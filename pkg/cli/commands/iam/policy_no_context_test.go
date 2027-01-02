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

func TestRunPolicyCreate_NoContext(t *testing.T) {
	err := runPolicyCreate(noCtxFlags(), "t-1", "test-policy", "desc", 10, "/tmp/nonexistent.yaml", "env=test")
	assertNoCtxErr(t, err)
}

func TestRunPolicyGet_NoContext(t *testing.T) {
	err := runPolicyGet(noCtxFlags(), "t-1", "test-policy")
	assertNoCtxErr(t, err)
}

func TestRunPolicyList_NoContext(t *testing.T) {
	err := runPolicyList(noCtxFlags(), "t-1", 1, 50)
	assertNoCtxErr(t, err)
}

func TestRunPolicyUpdate_NoContext(t *testing.T) {
	err := runPolicyUpdate(noCtxFlags(), "t-1", "test-policy", "updated desc", 20, "/tmp/nonexistent.yaml", "env=prod")
	assertNoCtxErr(t, err)
}

func TestRunPolicyDelete_NoContext(t *testing.T) {
	err := runPolicyDelete(noCtxFlags(), "t-1", "test-policy")
	assertNoCtxErr(t, err)
}

func TestRunPolicyValidate_NoContext(t *testing.T) {
	err := runPolicyValidate(noCtxFlags(), "t-1", "/tmp/nonexistent.yaml")
	assertNoCtxErr(t, err)
}

func TestRunPolicyTest_NoContext(t *testing.T) {
	err := runPolicyTest(noCtxFlags(), "t-1", "user-1", "admin", "grp-1", "read", "/api/v1/data", "{}")
	assertNoCtxErr(t, err)
}
