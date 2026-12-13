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

package v1

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKMSAccessDoc_NamesBothRequirements: kmsRoutes mounts every KMS route
// behind the admin role and the system-tenant guard, so docs/kms/api.md
// names both requirements; an operator diagnosing a 403 for a caller that
// already holds admin finds the tenant requirement there (#2849 Codex P2).
func TestKMSAccessDoc_NamesBothRequirements(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "kms", "api.md"))
	if err != nil {
		t.Fatalf("read docs/kms/api.md: %v", err)
	}
	doc := string(raw)
	start := strings.Index(doc, "### REST is gated on the `admin` role")
	end := strings.Index(doc, "## 7. Status and error mapping")
	if start < 0 || end < start {
		t.Fatal("docs/kms/api.md has no REST access section before section 7")
	}
	access := doc[start:end]
	for _, want := range []string{
		"`admin`",
		"system tenant",
		"RequireTenant",
		"`hash` and `random`",
		"403",
	} {
		if !strings.Contains(access, want) {
			t.Errorf("the KMS REST access section does not mention %q", want)
		}
	}
	if strings.Contains(access, "The REST gate is role-based") {
		t.Error("the KMS REST access section still calls the gate role-based only")
	}
}

// TestKMSAccessDoc_ScopesTheGuaranteeToItsListener: the admin and
// system-tenant guards sit on the webservice mount only. The daemon's own
// REST listener mounts its KMS facade (SetKMSHandlers) without them, so the
// doc names the listener the guarantee covers and the one it does not
// (#2849 Codex P1).
func TestKMSAccessDoc_ScopesTheGuaranteeToItsListener(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "kms", "api.md"))
	if err != nil {
		t.Fatalf("read docs/kms/api.md: %v", err)
	}
	doc := string(raw)
	start := strings.Index(doc, "### REST is gated on the `admin` role")
	end := strings.Index(doc, "## 7. Status and error mapping")
	if start < 0 || end < start {
		t.Fatal("docs/kms/api.md has no REST access section before section 7")
	}
	access := doc[start:end]
	for _, want := range []string{
		"pkg/webservice/v1/router.go",
		"daemon REST listener",
		"SetKMSHandlers",
		"pkg/api/rest/kms_handlers.go",
		"does not cover",
	} {
		if !strings.Contains(access, want) {
			t.Errorf("the KMS REST access section does not mention %q", want)
		}
	}
	if strings.Contains(access, "every KMS route —") {
		t.Error("the KMS REST access section still claims the tenant guard on every KMS route of every listener")
	}
}
