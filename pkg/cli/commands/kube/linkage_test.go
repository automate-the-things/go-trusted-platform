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

package kube

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// refusedModules are the module path prefixes no binary of this repository
// links: Kubernetes itself, the provider and server modules that live outside
// k8s.io, and the Container Storage Interface, which the nested module's CSI
// driver alone speaks.
var refusedModules = []string{
	"github.com/container-storage-interface",
	"k8s.io",
	"github.com/virtual-kubelet",
	"sigs.k8s.io/controller-runtime",
	"sigs.k8s.io/apiserver-network-proxy",
	"go.etcd.io/etcd/server",
}

// refusedModule reports whether module path mod is one of refusedModules or
// below one.
func refusedModule(mod string) bool {
	return slices.ContainsFunc(refusedModules, func(refused string) bool {
		return mod == refused || strings.HasPrefix(mod, refused+"/")
	})
}

// linkedBinaries returns every main package under root/cmd as a ./cmd/...
// path, sorted. It reads the directory, so a new command is covered without
// an edit here.
func linkedBinaries(t *testing.T, root string) []string {
	t.Helper()
	var pkgs []string
	err := filepath.WalkDir(filepath.Join(root, "cmd"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.PackageClauseOnly)
		if err != nil {
			return err
		}
		if file.Name.Name != "main" {
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		pkgs = append(pkgs, "./"+filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatalf("read the commands: %v", err)
	}
	slices.Sort(pkgs)
	return slices.Compact(pkgs)
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test directory")
		}
		dir = parent
	}
}

// serverTags is the server build's tag set without `kubernetes`: the
// Makefile's derived set (make print-build-tags), which is the one place it
// is kept.
func serverTags(t *testing.T, root string) []string {
	t.Helper()
	out, err := exec.Command("make", "-s", "-C", root, "print-build-tags").Output()
	if err != nil {
		t.Fatalf("make print-build-tags: %v", err)
	}
	var tags []string
	for _, tag := range strings.Fields(string(out)) {
		if tag != BuildTag {
			tags = append(tags, tag)
		}
	}
	return tags
}

// kubernetesModules returns the refused modules linked into binaries built
// with tags.
func kubernetesModules(t *testing.T, root string, binaries, tags []string) []string {
	t.Helper()
	args := append([]string{"list", "-deps", "-tags", strings.Join(tags, " "),
		"-f", "{{if .Module}}{{.Module.Path}}{{end}}"}, binaries...)
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, stderr)
	}
	seen := map[string]bool{}
	var mods []string
	for _, m := range strings.Fields(string(out)) {
		if refusedModule(m) && !seen[m] {
			seen[m] = true
			mods = append(mods, m)
		}
	}
	return mods
}

// A new directory under cmd/ is one of the linked binaries without an edit,
// and the list of this repository is the list the go command gives.
func TestLinkedBinariesAreEveryCommand(t *testing.T) {
	tree := t.TempDir()
	for path, src := range map[string]string{
		"cmd/existing/main.go":     "package main\n",
		"cmd/existing/extra.go":    "package main\n",
		"cmd/added/main.go":        "package main\n",
		"cmd/group/nested/main.go": "package main\n",
		"cmd/library/library.go":   "package library\n",
		"cmd/testonly/x_test.go":   "package main\n",
		"cmd/assets/index.html":    "<html></html>\n",
		"other/main.go":            "package main\n",
	} {
		file := filepath.Join(tree, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"./cmd/added", "./cmd/existing", "./cmd/group/nested"}
	if got := linkedBinaries(t, tree); !slices.Equal(got, want) {
		t.Errorf("linkedBinaries of a tree = %v, want %v", got, want)
	}

	root := moduleRoot(t)
	got := linkedBinaries(t, root)
	for _, binary := range []string{"./cmd/platformctl", "./cmd/platformd"} {
		if !slices.Contains(got, binary) {
			t.Errorf("linkedBinaries = %v, want %s in it", got, binary)
		}
	}
	cmd := exec.Command("go", "list", "-tags", strings.Join(serverTags(t, root), " "),
		"-f", `{{if eq .Name "main"}}./cmd/{{slice .ImportPath (len (printf "%s/cmd/" .Module.Path))}}{{end}}`, "./cmd/...")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list ./cmd/...: %v", err)
	}
	listed := strings.Fields(string(out))
	slices.Sort(listed)
	if !slices.Equal(got, listed) {
		t.Errorf("linkedBinaries = %v, go list gives %v", got, listed)
	}
}

// A refused entry covers the module and every module below it, and no
// module that only starts with the same letters.
func TestRefusedModule(t *testing.T) {
	for mod, want := range map[string]bool{
		"k8s.io/api":       true,
		"k8s.io/apiserver": true,
		"github.com/virtual-kubelet/virtual-kubelet":              true,
		"sigs.k8s.io/controller-runtime":                          true,
		"sigs.k8s.io/apiserver-network-proxy/konnectivity-client": true,
		"go.etcd.io/etcd/server/v3":                               true,
		"github.com/container-storage-interface/spec":             true,
		"go.etcd.io/etcd/client/v3":                               false,
		"sigs.k8s.io/yaml":                                        false,
		"sigs.k8s.io/controller-runtime-other":                    false,
	} {
		if got := refusedModule(mod); got != want {
			t.Errorf("refusedModule(%q) = %v, want %v", mod, got, want)
		}
	}
}

// No binary of cmd/ links a Kubernetes, provider or API server module with
// the `kubernetes` tag on or off: the group reads manifests as plain
// documents and a live cluster through the reader plugin, a separate binary.
func TestNoKubernetesModuleInEitherTagState(t *testing.T) {
	if testing.Short() {
		t.Skip("lists the dependencies of every binary")
	}
	root := moduleRoot(t)
	base := serverTags(t, root)
	binaries := linkedBinaries(t, root)
	for name, tags := range map[string][]string{
		"kubernetes":  append(append([]string{}, base...), BuildTag),
		"!kubernetes": base,
	} {
		if mods := kubernetesModules(t, root, binaries, tags); len(mods) > 0 {
			t.Errorf("%s: %v link %v", name, binaries, mods)
		}
	}
}
