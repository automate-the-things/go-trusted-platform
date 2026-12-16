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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// linkedBinaries are the binaries that must link no k8s.io module.
var linkedBinaries = []string{"./cmd/platformctl", "./cmd/platformd"}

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

// kubernetesModules returns the k8s.io modules linked into the binaries
// built with tags.
func kubernetesModules(t *testing.T, root string, tags []string) []string {
	t.Helper()
	args := append([]string{"list", "-deps", "-tags", strings.Join(tags, " "),
		"-f", "{{if .Module}}{{.Module.Path}}{{end}}"}, linkedBinaries...)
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
		if strings.HasPrefix(m, "k8s.io/") && !seen[m] {
			seen[m] = true
			mods = append(mods, m)
		}
	}
	return mods
}

// platformctl and platformd link no k8s.io module with the `kubernetes` tag
// on or off: the group reads manifests as plain documents and a live cluster
// through the reader plugin, a separate binary.
func TestNoKubernetesModuleInEitherTagState(t *testing.T) {
	if testing.Short() {
		t.Skip("lists the dependencies of two binaries")
	}
	root := moduleRoot(t)
	base := serverTags(t, root)
	for name, tags := range map[string][]string{
		"kubernetes":  append(append([]string{}, base...), BuildTag),
		"!kubernetes": base,
	} {
		if mods := kubernetesModules(t, root, tags); len(mods) > 0 {
			t.Errorf("%s: %v link %v", name, linkedBinaries, mods)
		}
	}
}
