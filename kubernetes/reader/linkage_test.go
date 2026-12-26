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

package reader

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// refusedModules are the Kubernetes server and provider modules: the nested
// module reads a cluster as a client and holds no part of one.
var refusedModules = []string{
	"k8s.io/apiserver",
	"k8s.io/kubernetes",
	"k8s.io/kube-aggregator",
	"k8s.io/kube-scheduler",
	"k8s.io/kube-controller-manager",
	"k8s.io/controller-manager",
	"k8s.io/kubelet",
	"k8s.io/cri-api",
	"github.com/virtual-kubelet",
	"sigs.k8s.io/controller-runtime",
}

// The nested module links the Kubernetes client only, in every package.
func TestReaderLinksNoServerOrProviderModule(t *testing.T) {
	if testing.Short() {
		t.Skip("lists the dependencies of the nested module")
	}
	cmd := exec.Command("go", "list", "-deps", "-f", "{{if .Module}}{{.Module.Path}}{{end}}", "./...")
	cmd.Dir = ".." // the root of the nested module
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("go list: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("go list: %v", err)
	}
	mods := strings.Fields(string(out))
	slices.Sort(mods)
	mods = slices.Compact(mods)

	// The reader is built on client-go: a list without it is not the list of
	// this module, and would pass the check below without proving anything.
	if !slices.Contains(mods, "k8s.io/client-go") {
		t.Fatalf("the dependency list does not hold k8s.io/client-go: %v", mods)
	}
	for _, mod := range mods {
		for _, refused := range refusedModules {
			if mod == refused || strings.HasPrefix(mod, refused+"/") {
				t.Errorf("the nested module links %s", mod)
			}
		}
	}
}
