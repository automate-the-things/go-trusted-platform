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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// profile covers high at 95%, low at 50% and none at 0%; the first block of
// low is reported twice and covered by the second report only.
const profile = "mode: atomic\n" +
	"m/high/a.go:1.1,2.2 19 3\nm/high/a.go:3.1,4.2 1 0\n" +
	"m/low/a.go:1.1,2.2 5 0\nm/low/a.go:1.1,2.2 5 1\nm/low/b.go:1.1,2.2 5 0\n" +
	"m/none/a.go:1.1,2.2 4 0\nm/none/a.go:3.1,3.2 0 0\n"

// inputs writes the two files and returns the flags that name them.
func inputs(t *testing.T, profile, floors string) []string {
	t.Helper()
	dir := t.TempDir()
	p, f := filepath.Join(dir, "cover.out"), filepath.Join(dir, "floors.tsv")
	require.NoError(t, os.WriteFile(p, []byte(profile), 0o644))
	require.NoError(t, os.WriteFile(f, []byte(floors), 0o644))
	return []string{"-profile", p, "-floors", f, "-min", "90"}
}

func TestRunHoldsEachPackage(t *testing.T) {
	for name, tc := range map[string]struct {
		floors string
		extra  []string
		want   []string
	}{
		"every package at its floor": {floors: "# note\n\nm/low\t50\nm/none\t0\n"},
		"a package under its floor": {floors: "m/low\t51\nm/none\t0\n",
			want: []string{"m/low: 50.0% of its statements are covered, it needs 51%"}},
		"a package without a floor under the minimum": {floors: "m/low\t50\n",
			want: []string{"m/none: 0.0% of its statements are covered, it needs 90%"}},
		"a floor for a package that did not run": {floors: "m/low\t50\nm/none\t0\nm/gone\t10\n",
			want: []string{"m/gone: it has a floor but is not in the coverage run"}},
		"a floor that holds nothing": {floors: "m/low\t50\nm/none\t0\nm/high\t90\n",
			want: []string{"m/high: its floor of 90% is not below the minimum of 90%"}},
		"a total under its minimum": {floors: "m/low\t50\nm/none\t0\n", extra: []string{"-total", "71"},
			want: []string{"total: 70.5% of the statements are covered, the run needs 71%"}},
		"a total at its minimum": {floors: "m/low\t50\nm/none\t0\n", extra: []string{"-total", "70"}},
	} {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			err := run(append(inputs(t, profile, tc.floors), tc.extra...), &out)
			if tc.want == nil {
				require.NoError(t, err)
				require.Contains(t, out.String(), "coverage 70.5%: 3 packages")
				return
			}
			require.Error(t, err)
			require.Empty(t, out.String())
			lines := strings.Split(err.Error(), "\n")
			require.Len(t, lines, 1+len(tc.want), "%v", err)
			for i, want := range tc.want {
				require.Contains(t, lines[i+1], want)
			}
		})
	}
}

// TestRaiseOnlyRaises asserts that a floor above the run stays, a floor under
// it rises, a package below the minimum gets a line, and a package at the
// minimum loses its line, as does one that did not run.
func TestRaiseOnlyRaises(t *testing.T) {
	args := inputs(t, profile, "m/gone\t5\nm/high\t20\nm/low\t60\n")
	require.NoError(t, run(append(args, "-raise"), &strings.Builder{}))
	got, err := os.ReadFile(args[3])
	require.NoError(t, err)
	require.Equal(t, floorsHeader+"m/low\t60\nm/none\t0\n", string(got))

	require.Equal(t, map[string]int{"m": 50}, raised(map[string]count{"m": {5, 10}}, map[string]int{"m": 40}, 90))
	require.Equal(t, map[string]int{"m": 89}, raised(map[string]count{"m": {5, 10}}, map[string]int{"m": 95}, 90))
}

// TestRaiseWritesTheFirstFloors asserts that -raise starts a floors file that
// the check then accepts, and that it replaces no file it cannot read.
func TestRaiseWritesTheFirstFloors(t *testing.T) {
	args := inputs(t, profile, "")
	require.NoError(t, os.Remove(args[3]))
	require.ErrorIs(t, run(args, &strings.Builder{}), os.ErrNotExist)
	require.NoError(t, run(append(args, "-raise"), &strings.Builder{}))
	got, err := os.ReadFile(args[3])
	require.NoError(t, err)
	require.Equal(t, floorsHeader+"m/low\t50\nm/none\t0\n", string(got))
	require.NoError(t, run(args, &strings.Builder{}))

	args = inputs(t, profile, "m/low\n")
	require.ErrorContains(t, run(append(args, "-raise"), &strings.Builder{}), "floors.tsv:1:")
	got, err = os.ReadFile(args[3])
	require.NoError(t, err)
	require.Equal(t, "m/low\n", string(got))
}

func TestRunRefusesBadInput(t *testing.T) {
	good := "m/low\t50\nm/none\t0\n"
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no files":                  {[]string{"-min", "90"}, "-profile and -floors are required"},
		"an argument":               {append(inputs(t, profile, good), "x"), "no arguments"},
		"an unknown flag":           {[]string{"-other"}, "-other"},
		"no minimum":                {inputs(t, profile, good)[:4], "-min is a percent"},
		"a total over 100":          {append(inputs(t, profile, good), "-total", "101"), "-total from 0 to 100"},
		"a missing profile":         {[]string{"-profile", "absent", "-floors", "absent", "-min", "90"}, "absent"},
		"a missing floors file":     {append(inputs(t, profile, good), "-floors", "absent"), "absent"},
		"an empty profile":          {inputs(t, "mode: atomic\n", good), "holds no statement"},
		"a line that is no block":   {inputs(t, "mode: atomic\nm/a.go 1 1\n", good), "cover.out:2:"},
		"statements that no number": {inputs(t, "m/a.go:1.1,2.2 x 1\n", good), "statements"},
		"a count that is no number": {inputs(t, "m/a.go:1.1,2.2 1 x\n", good), "count"},
		"a floor with no percent":   {inputs(t, profile, "m/low\n"), "floors.tsv:1:"},
		"a floor over 100":          {inputs(t, profile, "m/low\t101\n"), "floors.tsv:1:"},
		"two floors for a package":  {inputs(t, profile, good+"m/low\t1\n"), "floors.tsv:3: m/low has two floors"},
	} {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			require.ErrorContains(t, run(tc.args, &out), tc.want)
			require.Empty(t, out.String())
		})
	}
}
