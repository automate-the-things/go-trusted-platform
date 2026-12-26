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

package kubedns

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// compiledFiles returns the non-test files `go list` compiles with tags.
func compiledFiles(t *testing.T, tags string) []string {
	t.Helper()
	out, err := exec.Command("go", "list", "-tags", tags, "-f", `{{join .GoFiles " "}}`, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list -tags %q: %v\n%s", tags, err, out)
	}
	return strings.Fields(string(out))
}

func TestBuiltOnlyUnderKubernetesTag(t *testing.T) {
	want := []string{"doc.go", "errors.go", "stub.go"}
	if got := compiledFiles(t, ""); !slices.Equal(got, want) {
		t.Errorf("without the tag: compiled %v, want %v", got, want)
	}
	got := compiledFiles(t, "kubernetes")
	if slices.Contains(got, "stub.go") {
		t.Errorf("with the tag: compiled %v, which has stub.go", got)
	}
	if !slices.Contains(got, "names.go") {
		t.Errorf("with the tag: compiled %v, which lacks names.go", got)
	}
}
