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

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// module writes a module whose packages differ in how they see the tag x:
// split has a file for each state, user imports split, testsplit has a test
// file for one state, only has tests for the state without x, embeds selects
// another embedded file, and same does not see the tag at all.
func module(t *testing.T) {
	t.Helper()
	root := t.TempDir()
	for name, text := range map[string]string{
		"go.mod":                 "module example.com/m\n\ngo 1.25\n",
		"split/on.go":            "//go:build x\n\npackage split\n\nconst On = true\n",
		"split/off.go":           "//go:build !x\n\npackage split\n\nconst On = false\n",
		"split/split_test.go":    "package split\n",
		"user/user.go":           "package user\n\nimport \"example.com/m/split\"\n\nvar On = split.On\n",
		"user/user_test.go":      "package user\n",
		"testsplit/a.go":         "package testsplit\n",
		"testsplit/a_test.go":    "package testsplit\n",
		"testsplit/off_test.go":  "//go:build !x\n\npackage testsplit\n",
		"only/a.go":              "package only\n",
		"only/off_test.go":       "//go:build !x\n\npackage only\n",
		"gone/a.go":              "package gone\n",
		"gone/on_test.go":        "//go:build x\n\npackage gone\n",
		"embeds/a.go":            "package embeds\n",
		"embeds/on_test.go":      "//go:build x\n\npackage embeds\n\nimport _ \"embed\"\n\n//go:embed on.txt\nvar s string\n",
		"embeds/off_test.go":     "//go:build !x\n\npackage embeds\n\nimport _ \"embed\"\n\n//go:embed off.txt\nvar s string\n",
		"embeds/on.txt":          "on",
		"embeds/off.txt":         "off",
		"same/same.go":           "package same\n",
		"same/same_test.go":      "package same\n",
		"untested/on.go":         "//go:build x\n\npackage untested\n",
		"untested/both.go":       "package untested\n",
		"testdata/ignored/a.go":  "package ignored\n",
		"same/testdata/note.txt": "n",
	} {
		file := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
		require.NoError(t, os.WriteFile(file, []byte(text), 0o644))
	}
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOWORK", "off")
	t.Chdir(root)
}

func TestRunLeavesOutOnlyThePackageBuiltFromTheSameFiles(t *testing.T) {
	module(t)
	var out strings.Builder
	require.NoError(t, run([]string{"-main", "x y", "-tags", "y", "./..."}, &out, io.Discard, goList))
	require.Equal(t, []string{
		"example.com/m/embeds",
		"example.com/m/only",
		"example.com/m/split",
		"example.com/m/testsplit",
		"example.com/m/user",
	}, strings.Fields(out.String()))
}

func TestRunExcludesWhatTheMainRunExcludesButNotAKeptPackage(t *testing.T) {
	module(t)
	var out strings.Builder
	require.NoError(t, run([]string{"-main", "x y", "-tags", "y", "-exclude", "m/split$|m/user$|m/embeds$", "-keep", "./user/", "./..."},
		&out, io.Discard, goList))
	require.Equal(t, []string{"example.com/m/only", "example.com/m/testsplit", "example.com/m/user"}, strings.Fields(out.String()))
}

func TestRunFailsAndPrintsNothing(t *testing.T) {
	module(t)
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		args []string
		list func(string, []string) ([]byte, error)
		want string
	}{
		"no pattern":           {args: []string{"-main", "x", "-tags", "y"}, want: "name the package patterns"},
		"no main tags":         {args: []string{"-tags", "y", "./..."}, want: "-main and -tags are required"},
		"no repeat tags":       {args: []string{"-main", "x", "-tags", " ", "./..."}, want: "-main and -tags are required"},
		"an unknown flag":      {args: []string{"-other"}, want: "-other"},
		"an invalid exclusion": {args: []string{"-main", "x", "-tags", "y", "-exclude", "(", "./..."}, want: "-exclude"},
		"an unknown package":   {args: []string{"-main", "x", "-tags", "y", "./absent"}, want: `tags "x"`},
		"no test binary":       {args: []string{"-main", "x", "-tags", "y", "./untested"}, want: "select no test binary"},
		"no difference":        {args: []string{"-main", "x", "-tags", "y", "./same"}, want: errNoPackages.Error()},
		"everything excluded":  {args: []string{"-main", "x", "-tags", "y", "-exclude", "split", "./split"}, want: errNoPackages.Error()},
		"a listing that is no JSON": {args: []string{"-main", "x", "-tags", "y", "./..."},
			list: func(string, []string) ([]byte, error) { return []byte("{"), nil }, want: "read the packages"},
		"a repeat listing that fails": {args: []string{"-main", "x", "-tags", "y", "./..."},
			list: func(tags string, patterns []string) ([]byte, error) {
				if tags == "y" {
					return nil, broken
				}
				return goList(tags, patterns)
			}, want: "broken"},
	} {
		t.Run(name, func(t *testing.T) {
			list := tc.list
			if list == nil {
				list = goList
			}
			var out strings.Builder
			require.ErrorContains(t, run(tc.args, &out, io.Discard, list), tc.want)
			require.Empty(t, out.String())
		})
	}
}

// TestSameBinaryNeedsEveryPackageDescribed asserts that a linked package a
// listing does not describe is a difference, not an assumed match.
func TestSameBinaryNeedsEveryPackageDescribed(t *testing.T) {
	b := build{content: map[string]string{"a.test": "1", "a": "2"}}
	require.True(t, sameBinary(b, b, []string{"a.test", "a"}, []string{"a.test", "a"}))
	require.False(t, sameBinary(b, b, []string{"a.test", "b"}, []string{"a.test", "b"}))
}

// TestListFieldsNameEveryComparedField asserts that `go list` is asked for
// each file list the comparison reads.
func TestListFieldsNameEveryComparedField(t *testing.T) {
	asked := strings.Split(listFields, ",")
	for _, typ := range []reflect.Type{reflect.TypeFor[files](), reflect.TypeFor[listed]()} {
		for i := range typ.NumField() {
			if f := typ.Field(i); !f.Anonymous {
				require.Contains(t, asked, f.Name)
			}
		}
	}
}
