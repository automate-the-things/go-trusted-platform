// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package arch

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// These checks hold SPEC row tls13-only (#3471): gosec's TLS check (G402) runs
// on the whole module, and a line it is told to skip says why.

var (
	gosecExcludeRe = regexp.MustCompile(`-exclude=(\S+)`)
	nosecRe        = regexp.MustCompile(`#nosec\b(.*)`)
	nosecReasonRe  = regexp.MustCompile(`\s--\s+\S`)
	skipVerifyRe   = regexp.MustCompile(`InsecureSkipVerify\s*:\s*true`)
)

// excludesTLSCheck reports whether a gosec command line excludes G402.
func excludesTLSCheck(command string) bool {
	for _, m := range gosecExcludeRe.FindAllStringSubmatch(command, -1) {
		for _, rule := range strings.Split(m[1], ",") {
			if rule == "G402" {
				return true
			}
		}
	}
	return false
}

// unexplainedTLSLines returns "line: text" for every line of a Go file that
// silences G402 without a reason, or that skips certificate verification
// without an annotation that names G402.
func unexplainedTLSLines(source string) []string {
	var findings []string
	for i, line := range strings.Split(source, "\n") {
		trimmed := strings.TrimSpace(line)
		annotation := nosecRe.FindStringSubmatch(line)
		namesTLS := len(annotation) > 1 && strings.Contains(annotation[1], "G402")
		skips := !strings.HasPrefix(trimmed, "//") && skipVerifyRe.MatchString(line)
		if (skips && !namesTLS) || (namesTLS && !nosecReasonRe.MatchString(annotation[1])) {
			findings = append(findings, fmt.Sprintf("%d: %s", i+1, trimmed))
		}
	}
	return findings
}

func TestGosecRunsTheTLSCheck(t *testing.T) {
	for _, target := range []string{"gosec", "gosec-sarif"} {
		t.Run(target, func(t *testing.T) {
			cmd := exec.Command("make", "-n", "--no-print-directory", target)
			cmd.Dir = repoRoot(t)
			cmd.Env = makeEnv()
			out, err := cmd.Output()
			require.NoError(t, err)
			require.Regexp(t, gosecExcludeRe, string(out), "no gosec command found")
			require.False(t, excludesTLSCheck(string(out)), "make %s excludes G402, gosec's TLS check", target)
		})
	}
}

func TestExcludesTLSCheck(t *testing.T) {
	require.True(t, excludesTLSCheck("gosec -exclude=G402 ./..."))
	require.True(t, excludesTLSCheck("gosec -exclude=G401,G402,G407 ./..."))
	require.False(t, excludesTLSCheck("gosec -exclude=G401,G407 ./..."))
}

// TestTLSAnnotationsNameTheirReason reads the files gosec reads: test files
// and the harnesses under test/ are outside its scan.
func TestTLSAnnotationsNameTheirReason(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	read := 0
	for _, rel := range trackedFiles(t, root, "cmd", "internal", "pkg", "sdk/go") {
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, rel))
		require.NoError(t, err)
		read++
		for _, finding := range unexplainedTLSLines(string(data)) {
			t.Errorf("%s:%s: name the reason: // #nosec G402 -- <reason>", rel, finding)
		}
	}
	require.NotZero(t, read, "no Go file read")
}

func TestUnexplainedTLSLines(t *testing.T) {
	skip := "InsecureSkip" + "Verify: true,"
	for _, tc := range []struct {
		name, line string
		found      bool
	}{
		{"skip with a reason", skip + " // #nosec G402 -- capture only", false},
		{"skip without an annotation", skip, true},
		{"skip under a golangci-lint annotation", skip + " //nolint:gosec // capture only", true},
		{"skip under an annotation for no rule", skip + " // #nosec -- capture only", true},
		{"annotation without a reason", "MinVersion: v, // #nosec G402", true},
		{"annotation with an empty reason", "MinVersion: v, // #nosec G402 -- ", true},
		{"annotation for another rule", "x := 1 // #nosec G115", false},
		{"comment", "// " + skip, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.found, len(unexplainedTLSLines(tc.line)) == 1)
		})
	}
}
