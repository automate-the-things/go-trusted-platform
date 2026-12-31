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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// These checks hold #4092: check-insecure-tls searches the files git knows,
// not the whole workspace, and fails when it cannot search.

const insecureTLSScript = "scripts/check-insecure-tls.sh"

// The forbidden literals, in parts so that the check does not find this file.
const (
	skipVerifyLiteral = "InsecureSkip" + "Verify: true"
	plaintextLiteral  = "insecure." + "NewCredentials()"
)

// insecureTLSEnv is the whole environment of the script and of git: none of
// the caller's GIT_* variables, no user or system configuration, and no
// repository found above dir.
func insecureTLSEnv(t *testing.T, dir string) []string {
	t.Helper()
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + t.TempDir(),
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CEILING_DIRECTORIES=" + filepath.Dir(dir),
	}
}

func writeInsecureTLSFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
}

// insecureTLSRepo makes a repository that tracks the files of tracked and
// holds those of untracked beside them.
func insecureTLSRepo(t *testing.T, tracked, untracked map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	writeInsecureTLSFiles(t, dir, tracked)
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = insecureTLSEnv(t, dir)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "git %v: %s", args, out)
	}
	writeInsecureTLSFiles(t, dir, untracked)
	return dir
}

// runInsecureTLSCheck runs the script in dir and returns its exit code and
// its output.
func runInsecureTLSCheck(t *testing.T, dir string) (int, string) {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), insecureTLSScript))
	cmd.Dir = dir
	cmd.Env = insecureTLSEnv(t, dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exitErr *exec.ExitError
		require.True(t, errors.As(err, &exitErr), "bash: %v\n%s", err, out)
		return exitErr.ExitCode(), string(out)
	}
	return 0, string(out)
}

func TestInsecureTLSCheck(t *testing.T) {
	t.Parallel()
	clean := map[string]string{"clean.go": "package a\n"}
	skipVerify := "package a\n\nvar c = tls.Config{" + skipVerifyLiteral + "}\n"
	plaintext := "package a\n\nvar c = " + plaintextLiteral + "\n"

	for _, tc := range []struct {
		name               string
		tracked, untracked map[string]string
		// want is a violation the output names; empty means the check passes.
		want string
	}{
		{name: "a clean tree passes", tracked: clean},
		{name: "a tracked file that skips verification fails",
			tracked: map[string]string{"pkg/a/dial.go": skipVerify}, want: "pkg/a/dial.go:3:"},
		{name: "a new file that skips verification fails",
			tracked: clean, untracked: map[string]string{"pkg/a/dial.go": skipVerify}, want: "pkg/a/dial.go:3:"},
		{name: "a tracked file with plaintext credentials fails",
			tracked: map[string]string{"pkg/a/dial.go": plaintext}, want: "pkg/a/dial.go:3:"},
		{name: "a new file with plaintext credentials fails",
			tracked: clean, untracked: map[string]string{"pkg/a/dial.go": plaintext}, want: "pkg/a/dial.go:3:"},
		{name: "the allowlisted paths pass", tracked: map[string]string{
			"pkg/bootstrap/virtual_media.go":         skipVerify,
			"pkg/bmc/discovery.go":                   skipVerify,
			"pkg/cli/commands/bmc/standalone.go":     skipVerify,
			"test/integration/bmc/harness.go":        skipVerify,
			"pkg/app/nts_provision.go":               skipVerify,
			"sdk/go/transport/unix/adapter.go":       plaintext,
			"sdk/go/transport/unix/adapter_other.go": "package a\n",
		}},
		{name: "one allowlist does not cover the other search",
			tracked: map[string]string{"pkg/bmc/discovery.go": plaintext}, want: "pkg/bmc/discovery.go:3:"},
		{name: "a line that is only a comment passes", tracked: map[string]string{
			"a.go": "package a\n\n// " + skipVerifyLiteral + "\n\t// " + plaintextLiteral + "\n",
		}},
		{name: "a file in an ignored directory is not read",
			tracked:   map[string]string{".gitignore": "/cache/\n", "clean.go": "package a\n"},
			untracked: map[string]string{"cache/a.go": skipVerify, "cache/b.go": plaintext}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, out := runInsecureTLSCheck(t, insecureTLSRepo(t, tc.tracked, tc.untracked))
			if tc.want == "" {
				require.Zero(t, rc, out)
				return
			}
			require.Equal(t, 1, rc, out)
			require.Contains(t, out, "FORBIDDEN")
			require.Contains(t, out, tc.want)
		})
	}
}

// TestInsecureTLSCheckFailsClosed: a search that cannot run is not a pass.
func TestInsecureTLSCheckFailsClosed(t *testing.T) {
	dir := t.TempDir()
	writeInsecureTLSFiles(t, dir, map[string]string{"clean.go": "package a\n"})
	rc, out := runInsecureTLSCheck(t, dir)
	require.Greater(t, rc, 1, out)
	require.Contains(t, out, "could not search")
	require.NotContains(t, out, "check passed")
}

// TestInsecureTLSMakeTarget: the target CI calls runs the script and nothing
// that could hide its result.
func TestInsecureTLSMakeTarget(t *testing.T) {
	cmd := exec.Command("make", "-n", "--no-print-directory", "check-insecure-tls")
	cmd.Dir = repoRoot(t)
	cmd.Env = makeEnv()
	out, err := cmd.Output()
	require.NoError(t, err)
	require.Equal(t, "bash "+insecureTLSScript, strings.TrimSpace(string(out)))
}
