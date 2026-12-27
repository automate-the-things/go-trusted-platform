// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenant

import (
	"net/http"
	"strings"
	"testing"
)

// TestWithheldBody_NeverPrintsASuccessBody: a refusal assertion that fails
// because the server answered a success prints no token.
func TestWithheldBody_NeverPrintsASuccessBody(t *testing.T) {
	const token = "owner-token-secret"
	for _, code := range []int{http.StatusOK, http.StatusCreated} {
		if got := withheldBody(code, `{"token":"`+token+`"}`); strings.Contains(got, token) {
			t.Fatalf("HTTP %d: printed %q", code, got)
		}
	}
	if got := withheldBody(http.StatusForbidden, "denied"); !strings.Contains(got, "denied") {
		t.Fatalf("a refusal body is printed: got %q", got)
	}
}
