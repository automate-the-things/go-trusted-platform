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
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func run(args ...string) error {
	cmd := NewCommand()
	cmd.SetArgs(args)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	return cmd.Execute()
}

// Without the tag every invocation of the group is the descriptive error;
// with it the group serves assess, import and cluster create/scale/delete.
func TestGroupPerTagState(t *testing.T) {
	if !Built {
		for _, args := range [][]string{nil, {"assess", "x.yaml"}, {"import", "--kubeconfig", "k"}, {"cluster", "create", "c1"}, {"--help"}} {
			err := run(args...)
			if !errors.Is(err, ErrNotBuilt) {
				t.Fatalf("kube %v: got %v, want ErrNotBuilt", args, err)
			}
		}
		if !strings.Contains(ErrNotBuilt.Error(), "-tags "+BuildTag) {
			t.Fatalf("ErrNotBuilt does not name the build tag: %v", ErrNotBuilt)
		}
		return
	}
	want := map[string][]string{"assess": nil, "import": nil, "cluster": {"create", "delete", "scale"}}
	cmd := NewCommand()
	got := map[string]*cobra.Command{}
	for _, c := range cmd.Commands() {
		got[c.Name()] = c
	}
	for name, subs := range want {
		c, ok := got[name]
		if !ok {
			t.Fatalf("kube has no %s verb", name)
		}
		var names []string
		for _, s := range c.Commands() {
			names = append(names, s.Name())
		}
		if strings.Join(names, ",") != strings.Join(subs, ",") {
			t.Fatalf("kube %s subcommands = %v, want %v", name, names, subs)
		}
	}
}
