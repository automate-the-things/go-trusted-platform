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

package testutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	frozenList   = "frozen: true\nguards:\n  - id: g\n"
	unfrozenList = "frozen: false\nguards:\n  - id: g\n"
)

// surfaceFixture writes a module with the list and the golden files, and
// compares its testdata/*.golden for the guard g.
func surfaceFixture(t *testing.T, list string, files map[string]string, read func(string) (SurfaceFacts, error)) ([]string, error) {
	t.Helper()
	root := t.TempDir()
	write := func(rel, text string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
		require.NoError(t, os.WriteFile(p, []byte(text), 0o600))
	}
	if list != "" {
		write(PublicSurfaceList, list)
	}
	for name, text := range files {
		write("testdata/"+name, text)
	}
	return CompareReleasedGolden(root, "g", read, "testdata/*.golden")
}

// typedLine reads "<name> <type>" lines, and "need <owner>.<name>" as a demand.
func typedLine(text string) (SurfaceFacts, error) {
	facts := SurfaceFacts{Keeps: map[string]string{}, Demands: map[string]string{}}
	for _, line := range strings.Fields(strings.ReplaceAll(text, " ", ":")) {
		name, typ, _ := strings.Cut(line, ":")
		if name == "need" {
			owner, _, _ := strings.Cut(typ, ".")
			facts.Demands[typ] = owner
			continue
		}
		facts.Keeps[name] = typ
	}
	return facts, nil
}

// TestReleasedGolden_RemovedFailsWhenFrozen: the golden file was rewritten in
// the same change, and the removal, the change and the new demand still fail.
func TestReleasedGolden_RemovedFailsWhenFrozen(t *testing.T) {
	problems, err := surfaceFixture(t, frozenList, map[string]string{
		"r.golden": "GET /a\n", "r.released.golden": "# header\nGET /a\nGET /b\n",
	}, LineFacts)
	require.NoError(t, err)
	require.Equal(t, []string{"testdata/r.golden: removed: GET /b"}, problems)

	problems, err = surfaceFixture(t, frozenList, map[string]string{
		"r.golden": "a string\nb int\nneed a.x\nneed new.y\nnew int\n", "r.released.golden": "a string\nb string\nneed a.old\n",
	}, typedLine)
	require.NoError(t, err)
	require.Equal(t, []string{
		`testdata/r.golden: changed: b: was "string", is "int"`,
		"testdata/r.golden: now demanded: a.x",
	}, problems)

	// A whole golden file removed with its last line.
	problems, err = surfaceFixture(t, frozenList, map[string]string{
		"a.golden": "x\n", "a.released.golden": "x\n", "gone.released.golden": "y\n",
	}, LineFacts)
	require.NoError(t, err)
	require.Len(t, problems, 1)
	require.Contains(t, problems[0], "testdata/gone.golden: the last release has it")
}

// TestReleasedGolden_AddedPassesWhenFrozen: an added line passes.
func TestReleasedGolden_AddedPassesWhenFrozen(t *testing.T) {
	problems, err := surfaceFixture(t, frozenList, map[string]string{
		"r.golden": "GET /a\nGET /b\n", "r.released.golden": "GET /a\n",
	}, LineFacts)
	require.NoError(t, err)
	require.Empty(t, problems)
}

// TestReleasedGolden_MissingFileFailsWhenFrozen: no answer is never a pass.
func TestReleasedGolden_MissingFileFailsWhenFrozen(t *testing.T) {
	problems, err := surfaceFixture(t, frozenList, map[string]string{
		"a.golden": "x\n", "a.released.golden": "x\n", "r.golden": "GET /a\n",
	}, LineFacts)
	require.NoError(t, err)
	require.Len(t, problems, 1)
	require.Contains(t, problems[0], "testdata/r.released.golden, the golden file of the last release, is missing")

	golden := map[string]string{"r.golden": "x\n", "r.released.golden": "x\n"}
	for name, tc := range map[string]struct {
		list  string
		files map[string]string
		want  string
	}{
		"no list":               {"", golden, "read the freeze switch"},
		"a list not YAML":       {"frozen: [\n", golden, "read the freeze switch"},
		"no switch":             {"guards:\n  - id: g\n", golden, "has no frozen: true or frozen: false"},
		"a switch not a bool":   {"frozen: later\nguards:\n  - id: g\n", golden, "read the freeze switch"},
		"an unlisted guard":     {"frozen: true\nguards:\n  - id: other\n", golden, `lists no guard "g"`},
		"no golden file":        {frozenList, nil, "no golden file matches"},
		"no golden, unfrozen":   {unfrozenList, nil, "no golden file matches"},
		"golden gone, unfrozen": {unfrozenList, map[string]string{"r.released.golden": "x\n"}, "testdata/r.golden is missing"},
		"an empty golden file":  {frozenList, map[string]string{"r.golden": "# x\n"}, "r.golden lists nothing"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := surfaceFixture(t, tc.list, tc.files, LineFacts)
			require.ErrorContains(t, err, tc.want)
		})
	}

	_, err = CompareReleasedGolden(writeFrozenList(t), "g", LineFacts, "testdata/r.txt")
	require.ErrorContains(t, err, "testdata/r.txt does not name a .golden file")
}

// writeFrozenList is a module with the frozen list and nothing else.
func writeFrozenList(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	p := filepath.Join(root, filepath.FromSlash(PublicSurfaceList))
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
	require.NoError(t, os.WriteFile(p, []byte(frozenList), 0o600))
	return root
}

// TestReleasedGolden_NothingComparedBeforeTheFreeze: a removal and a missing
// released file pass while the switch is false.
func TestReleasedGolden_NothingComparedBeforeTheFreeze(t *testing.T) {
	for _, files := range []map[string]string{
		{"r.golden": "GET /a\n", "r.released.golden": "GET /a\nGET /b\n"},
		{"r.golden": "GET /a\n"},
	} {
		problems, err := surfaceFixture(t, unfrozenList, files, LineFacts)
		require.NoError(t, err)
		require.Empty(t, problems)
	}
}
