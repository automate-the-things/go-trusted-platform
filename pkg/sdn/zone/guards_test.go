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

// Package zone — architecture guard tests.
//
// These tests walk the source tree and assert structural invariants that
// cannot be expressed in the type system:
//
//   - No forbidden OID arc (1.3.6.1.4.1.99999) appears in production pkg/ code.
//   - The stale identifiers VLANFlowManager, FirewallZone, and
//     NetworkPhaseProduction do not appear in production (non-test) pkg/ code.
//   - Shipped template YAML files in configs/platform/templates/**/*.yaml
//     contain no network/pool entry named "production".
//
// All checks use filepath.WalkDir for speed; no shell-outs.
package zone_test

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// repoRoot resolves the repository root by walking up from this file's
// location until a go.mod is found.
func repoRoot(t *testing.T) string {
	t.Helper()
	// This file lives at pkg/sdn/zone/guards_test.go; the root is three
	// directories up.
	dir, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatalf("cannot resolve repo root: %v", err)
	}
	// Sanity check: go.mod must exist there.
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
		t.Fatalf("repo root %s has no go.mod: %v", dir, err)
	}
	return dir
}

// isPkgTestFile reports whether the file path refers to a test file inside
// pkg/ (_test.go suffix or .disabled suffix used for disabled tests).
func isPkgTestFile(path string) bool {
	return strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, ".disabled")
}

// TestGuard_NoForbiddenOIDArcs asserts that the bare forbidden OID arc string
// "1.3.6.1.4.1.99999" does not appear anywhere in non-test Go source files
// under pkg/. Bare numeric literals like 99999 are permitted (test fixtures).
func TestGuard_NoForbiddenOIDArcs(t *testing.T) {
	root := repoRoot(t)
	pkgDir := filepath.Join(root, "pkg")

	const forbidden = "1.3.6.1.4.1.99999"

	var violations []string

	err := filepath.WalkDir(pkgDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		if isPkgTestFile(path) {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Contains(data, []byte(forbidden)) {
			rel, _ := filepath.Rel(root, path)
			violations = append(violations, rel)
		}
		return nil
	})

	assert.NoError(t, err)
	assert.Empty(t, violations,
		"forbidden OID arc %q found in production pkg/ files: %v", forbidden, violations)
}

// TestGuard_NoStaleNetworkIdentifiers asserts that the renamed/removed
// identifiers VLANFlowManager, FirewallZone, and NetworkPhaseProduction do not
// appear in production (non-test) Go source files under pkg/.
//
// VLANFlowManager was replaced by ZoneFlowManager in the Z3-Z9 refactor.
// FirewallZone and NetworkPhaseProduction never shipped but are forbidden to
// prevent accidental re-introduction.
func TestGuard_NoStaleNetworkIdentifiers(t *testing.T) {
	root := repoRoot(t)
	violations, err := staleIdentifierViolations(root, staleNetworkIdentifiers)
	assert.NoError(t, err)
	for _, id := range staleNetworkIdentifiers {
		assert.Empty(t, violations[id],
			"stale identifier %q found in production pkg/ files: %v", id, violations[id])
	}
}

// staleNetworkIdentifiers are the renamed or removed identifiers the guard
// forbids in production pkg/ code.
var staleNetworkIdentifiers = []string{
	"VLANFlowManager",
	"FirewallZone",
	"NetworkPhaseProduction",
	// The trusted zone and the fixed VLAN/VNI constants were retired
	// by the reference network (#708); numbering comes from netplan.
	"ZoneTrusted",
	"ZoneTenant",
	"ZonePublic",
	"DefaultTrustedVLAN",
	"TenantBase",
	"VNIBase",
}

// staleIdentifierViolations walks root's pkg/ tree and maps each identifier
// in ids found as a whole word in a production Go file to the files holding
// it. One alternation regexp is compiled before the walk, and its submatch
// names the identifier; it runs only on files a substring check flags.
func staleIdentifierViolations(root string, ids []string) (map[string][]string, error) {
	quoted := make([]string, len(ids))
	for i, id := range ids {
		quoted[i] = regexp.QuoteMeta(id)
	}
	re := regexp.MustCompile(`\b(` + strings.Join(quoted, "|") + `)\b`)

	violations := make(map[string][]string) // identifier → []file paths
	err := filepath.WalkDir(filepath.Join(root, "pkg"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		if isPkgTestFile(path) {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if !containsAny(data, ids) {
			// Go's regexp runs \b on its slow matcher; a plain substring
			// check clears nearly every file before the regexp sees it.
			return nil
		}
		seen := make(map[string]bool)
		for _, m := range re.FindAllSubmatch(data, -1) {
			id := string(m[1])
			if seen[id] {
				continue
			}
			seen[id] = true
			rel, _ := filepath.Rel(root, path)
			violations[id] = append(violations[id], rel)
		}
		return nil
	})
	return violations, err
}

// containsAny reports whether data holds any of ids as a substring.
func containsAny(data []byte, ids []string) bool {
	for _, id := range ids {
		if bytes.Contains(data, []byte(id)) {
			return true
		}
	}
	return false
}

// TestStaleIdentifierViolationsReportsSeededFiles proves the single regexp
// still attributes each whole-word hit to its identifier and file, and skips
// test files and longer identifiers.
func TestStaleIdentifierViolationsReportsSeededFiles(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		path := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	write("pkg/a/a.go", "package a\nvar x = ZoneTrusted + VNIBase + ZoneTrusted\n")
	write("pkg/b/b.go", "package b\ntype VLANFlowManager struct{}\nvar y = MyVNIBaseline\n")
	write("pkg/b/b_test.go", "package b\nvar z = ZonePublic\n")

	violations, err := staleIdentifierViolations(root, staleNetworkIdentifiers)
	require.NoError(t, err)
	require.Equal(t, map[string][]string{
		"ZoneTrusted":     {filepath.Join("pkg", "a", "a.go")},
		"VNIBase":         {filepath.Join("pkg", "a", "a.go")},
		"VLANFlowManager": {filepath.Join("pkg", "b", "b.go")},
	}, violations)
}

// TestGuard_NoProductionNetworkNameInTemplates asserts that deployed template
// YAML files under configs/platform/templates/**/*.yaml contain no network or
// pool entry with name: production. The zone model uses descriptive zone names
// (trusted, provisioning, etc.); "production" is a pre-zone legacy identifier.
func TestGuard_NoProductionNetworkNameInTemplates(t *testing.T) {
	root := repoRoot(t)
	templatesDir := filepath.Join(root, "configs", "platform", "templates")

	_, statErr := os.Stat(templatesDir)
	require.NoError(t, statErr, "the shipped templates must be present")

	var violations []string

	err := filepath.WalkDir(templatesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return nil
		}
		f, openErr := os.Open(path)
		if openErr != nil {
			return openErr
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		lineNum := 0
		for scanner.Scan() {
			lineNum++
			line := scanner.Text()
			// Match YAML entries: "name: production" (with optional
			// surrounding whitespace). Must be an exact name value, not a
			// substring inside a longer name like "production-db".
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "name:") {
				value := strings.TrimSpace(strings.TrimPrefix(trimmed, "name:"))
				// Strip optional YAML quotes.
				value = strings.Trim(value, `"'`)
				if value == "production" {
					rel, _ := filepath.Rel(root, path)
					violations = append(violations, rel+":"+strconv.Itoa(lineNum))
				}
			}
		}
		return scanner.Err()
	})

	assert.NoError(t, err)
	assert.Empty(t, violations,
		"template YAML files must not use 'name: production' for networks/pools "+
			"(use zone-named segments instead): %v", violations)
}
