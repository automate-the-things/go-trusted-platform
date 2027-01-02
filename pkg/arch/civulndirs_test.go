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

package arch

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// ciModuleVulnStep is the ci.yml step that scans each module whose go.mod or
// go.sum a pull request changes (#2978).
const ciModuleVulnStep = "govulncheck (go.mod or go.sum changed, v1.81)"

func ciModuleVulnRun(t *testing.T) string {
	t.Helper()
	for _, job := range readCIMemoryWorkflow(t).Jobs {
		for _, step := range job.Steps {
			if step.Name == ciModuleVulnStep {
				return step.Run
			}
		}
	}
	t.Fatalf("ci.yml has no step %q", ciModuleVulnStep)
	return ""
}

// runModuleVulnStep runs the step's script in a scratch tree whose
// scripts/in-toolchain-image.sh records the command it is given.
func runModuleVulnStep(t *testing.T, dirs string, modules ...string) (string, []string, error) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found")
	}
	root := t.TempDir()
	for _, m := range modules {
		require.NoError(t, os.MkdirAll(filepath.Join(root, m), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, m, "go.mod"), []byte("module example.com/m\n"), 0o644))
	}
	log := filepath.Join(root, "calls.log")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "scripts"), 0o755))
	require.NoError(t, writeExecutable(filepath.Join(root, "scripts", "in-toolchain-image.sh"),
		[]byte("#!/bin/sh\nprintf '%s\\n' \"$2\" >> \""+log+"\"\n"), 0o755))
	cmd := exec.Command("bash", "-e", "-c", ciModuleVulnRun(t))
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOMOD_DIRS="+dirs, "TOOLCHAIN_IMAGE=toolchain:test")
	out, err := cmd.CombinedOutput()
	var calls []string
	if data, rerr := os.ReadFile(log); rerr == nil {
		calls = strings.Split(strings.TrimSpace(string(data)), "\n")
	}
	return string(out), calls, err
}

func TestCIModuleVulnStepScansEachModuleDir(t *testing.T) {
	out, calls, err := runModuleVulnStep(t, ". kubernetes", ".", "kubernetes")
	require.NoError(t, err, out)
	require.Len(t, calls, 2, out)
	require.Contains(t, calls[0], `make vuln GO_BUILD_TAGS="$(make -s print-build-tags)"`)
	require.Equal(t, "make vuln GOVULN_MODULES='kubernetes' GO_BUILD_TAGS=", calls[1])
}

func TestCIModuleVulnStepRefusesUnsafeDirNames(t *testing.T) {
	t.Parallel()
	for _, dirs := range []string{"a;b", "a'b", "a$b", "../kubernetes", "-x", "/abs"} {
		out, calls, err := runModuleVulnStep(t, dirs, "kubernetes")
		require.Error(t, err, "GOMOD_DIRS=%q passed:\n%s", dirs, out)
		require.Empty(t, calls, "GOMOD_DIRS=%q reached the toolchain stage", dirs)
	}
}

// TestMakeVulnScansInsideEachModule runs `make vuln` with a govulncheck stub
// that records where it ran: GOVULN_MODULES=<dir> scans inside <dir>, and a
// dir with no go.mod fails the target instead of scanning nothing.
func TestMakeVulnScansInsideEachModule(t *testing.T) {
	if testing.Short() {
		t.Skip("runs make")
	}
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make not found")
	}
	bin := t.TempDir()
	where := filepath.Join(t.TempDir(), "where.log")
	require.NoError(t, writeExecutable(filepath.Join(bin, "govulncheck"),
		[]byte("#!/bin/sh\npwd >> \""+where+"\"\n"), 0o755))
	mod := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mod, "go.mod"), []byte("module example.com/m\n"), 0o644))
	vuln := func(dir string) (string, error) {
		cmd := exec.Command("make", "-s", "--no-print-directory", "vuln", "GOVULN_MODULES="+dir, "GO_BUILD_TAGS=")
		cmd.Dir = repoRoot(t)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	out, err := vuln(mod)
	require.NoError(t, err, out)
	data, err := os.ReadFile(where)
	require.NoError(t, err)
	got, err := filepath.EvalSymlinks(strings.TrimSpace(string(data)))
	require.NoError(t, err)
	want, err := filepath.EvalSymlinks(mod)
	require.NoError(t, err)
	require.Equal(t, want, got, "make vuln scanned outside the GOVULN_MODULES dir")

	out, err = vuln(t.TempDir())
	require.Error(t, err, out)
	require.Contains(t, out, "is not a module dir")
}

// TestMakeVulnScansTheToolOfAToolOnlyModule runs `make vuln` with a
// govulncheck stub that records its arguments. A module that holds nothing but
// a tool is scanned with the pattern tool; every other module, one whose
// go list fails included, is scanned with ./... .
func TestMakeVulnScansTheToolOfAToolOnlyModule(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs make")
	}
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make not found")
	}
	const (
		pkg = "package main\n\nfunc main() {}\n"
		// The tool lies in a sibling module, so go list needs no network.
		tool = "module example.com/m\n\ngo 1.24\n\ntool example.com/tool/cmd/x\n\n" +
			"require example.com/tool v0.0.0\n\nreplace example.com/tool => ../tool\n"
		noTool = "module example.com/m\n\ngo 1.24\n"
	)
	for _, tc := range []struct {
		name  string
		files map[string]string
		tags  string
		// found makes the stub report a vulnerability, so that the symbol step
		// runs too and the target fails.
		found bool
		want  []string
	}{
		{name: "tool only", files: map[string]string{"go.mod": tool},
			want: []string{"-scan package tool"}},
		{name: "tool only, both steps", files: map[string]string{"go.mod": tool}, found: true,
			want: []string{"-scan package tool", "-scan symbol tool"}},
		{name: "package only", files: map[string]string{"go.mod": noTool, "main.go": pkg},
			want: []string{"-scan package ./..."}},
		{name: "package and tool", files: map[string]string{"go.mod": tool, "main.go": pkg},
			want: []string{"-scan package ./..."}},
		{name: "package behind a build tag and tool", tags: "extra",
			files: map[string]string{"go.mod": tool, "main.go": "//go:build extra\n\n" + pkg},
			want:  []string{"-scan package -tags=extra ./..."}},
		{name: "neither", files: map[string]string{"go.mod": noTool},
			want: []string{"-scan package ./..."}},
		{name: "go list fails", files: map[string]string{"go.mod": tool + "\nnot a directive\n"},
			want: []string{"-scan package ./..."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(name, content string) {
				path := filepath.Join(root, name)
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
				require.NoError(t, writeExecutable(path, []byte(content), 0o755))
			}
			args := filepath.Join(root, "args.log")
			stub := "#!/bin/sh\necho \"$*\" >> \"" + args + "\"\n"
			if tc.found {
				stub += "echo 'Vulnerability #1: GO-2000-0001'\nexit 3\n"
			}
			write("bin/govulncheck", stub)
			write("tool/go.mod", "module example.com/tool\n\ngo 1.24\n")
			write("tool/cmd/x/main.go", pkg)
			for name, content := range tc.files {
				write(filepath.Join("m", name), content)
			}

			cmd := exec.Command("make", "-s", "--no-print-directory", "vuln",
				"GOVULN_MODULES="+filepath.Join(root, "m"), "GO_BUILD_TAGS="+tc.tags)
			cmd.Dir = repoRoot(t)
			cmd.Env = append(os.Environ(), "GOPROXY=off", "GOFLAGS=", "GOWORK=off",
				"PATH="+filepath.Join(root, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if tc.found {
				require.Error(t, err, string(out))
			} else {
				require.NoError(t, err, string(out))
			}
			data, err := os.ReadFile(args)
			require.NoError(t, err, string(out))
			require.Equal(t, tc.want, strings.Split(strings.TrimSpace(string(data)), "\n"), string(out))
			if strings.HasSuffix(tc.want[0], " tool") {
				require.Contains(t, string(out), "scanning the pattern tool: example.com/tool/cmd/x")
			}
		})
	}
}
