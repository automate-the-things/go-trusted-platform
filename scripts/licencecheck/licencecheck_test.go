package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// realAllowlist is the project's own allowlist: the tests hold it to the
// format they test.
const realAllowlist = "../../docs/licence-allowlist.json"

// fixtureSource answers from testdata: the dir's modules.json in place of
// `go list -m -json all` and its packages.json in place of
// `go list -deps -json`. Module directories are paths under testdata.
type fixtureSource struct{}

func (fixtureSource) Modules(dir string) ([]goModule, error) {
	return decodeFile[goModule](filepath.Join(dir, "modules.json"))
}

func (fixtureSource) Packages(dir string) ([]listedPackage, error) {
	return decodeFile[listedPackage](filepath.Join(dir, "packages.json"))
}

func decodeFile[T any](file string) ([]T, error) {
	f, err := os.Open(file) //#nosec G304 -- a test fixture
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return decodeStream[T](filepath.Dir(file), f)
}

func runCheck(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, fixtureSource{}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// writeAllowlist writes an allowlist file under the test's temp dir.
func writeAllowlist(t *testing.T, body string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "allowlist.json")
	require.NoError(t, os.WriteFile(file, []byte(body), 0o600))
	return file
}

func TestLicenceCheck_AllowedPasses(t *testing.T) {
	code, stdout, stderr := runCheck(t, "-allowlist", realAllowlist,
		"-shipped", "testdata/go/allowed", "-npm", "testdata/npm/allowed/package-lock.json")

	assert.Equal(t, exitOK, code, stderr)
	assert.Empty(t, stderr)
	assert.Contains(t, stdout, "licence-check: every dependency licence is allowed or excepted")
	// The first-party module is listed with the licence found and does not
	// fail, though AGPL is not allowed.
	assert.Contains(t, stdout, "first-party: github.com/jeremyhahn/go-first v0.1.0-alpha: licence AGPL-3.0, from testdata/licences/first/LICENSE, shipped: not checked")
	// A module no package is built from is checked like the others.
	mods, missing, err := resolvedModules(fixtureSource{}, "testdata/go/allowed")
	require.NoError(t, err)
	assert.Empty(t, missing)
	unbuilt := map[string]bool{}
	for _, m := range mods {
		unbuilt[m.Path] = m.Unbuilt
	}
	assert.Equal(t, map[string]bool{
		"example.com/mit": false, "example.com/bsd3": false, "example.com/apache": false, "example.com/dual": false,
		"github.com/jeremyhahn/go-first": false, "example.com/testonly": true,
	}, unbuilt)
}

// TestLicenceCheck_UnbuiltModules holds the check to the whole build list: a
// module no package is built from (a test-only one) is judged by its licence,
// and one that is not downloaded is a source error.
func TestLicenceCheck_UnbuiltModules(t *testing.T) {
	t.Run("licence not allowed", func(t *testing.T) {
		code, _, stderr := runCheck(t, "-allowlist", realAllowlist, "-shipped", "testdata/go/testonly")

		assert.Equal(t, exitProblems, code)
		assert.Contains(t, stderr, "licence-check: example.com/testonly v9.9.9: licence GPL-3.0 is not allowed, from testdata/licences/gpl3/COPYING, not in the build\n")
		assert.Contains(t, stderr, "FAILED: 1 dependency licence problem(s)")
	})
	t.Run("not downloaded", func(t *testing.T) {
		code, stdout, stderr := runCheck(t, "-allowlist", realAllowlist, "-shipped", "testdata/go/testonly-missing")

		assert.Equal(t, exitSource, code)
		assert.Contains(t, stderr, "example.com/testonly v9.9.9 is in the build list of testdata/go/testonly-missing but has no source directory; run `go mod download all` in testdata/go/testonly-missing")
		assert.NotContains(t, stdout+stderr, "every dependency")
	})
	t.Run("built elsewhere", func(t *testing.T) {
		code, _, stderr := runCheck(t, "-allowlist", realAllowlist, "-shipped", "testdata/go/testonly", "-build", "testdata/go/testonly-built")

		assert.Equal(t, exitProblems, code)
		assert.Contains(t, stderr, "example.com/testonly v9.9.9: licence GPL-3.0 is not allowed, from testdata/licences/gpl3/COPYING, build only\n")
		assert.Contains(t, stderr, "FAILED: 1 dependency licence problem(s)")
	})
}

// TestLicenceCheck_EachSourceIsJudged holds the check to the licence of every
// source of one name and version, whichever is read first.
func TestLicenceCheck_EachSourceIsJudged(t *testing.T) {
	t.Run("lockfile names a package twice", func(t *testing.T) {
		code, _, stderr := runCheck(t, "-allowlist", realAllowlist, "-npm", "testdata/npm/twice/package-lock.json")

		assert.Equal(t, exitProblems, code)
		assert.Contains(t, stderr, "licence-check: left-pad 1.3.0: licence GPL-3.0-only is not allowed, from testdata/npm/twice/package-lock.json (node_modules/z/node_modules/left-pad), build only\n")
		assert.Contains(t, stderr, "FAILED: 1 dependency licence problem(s)")
	})
	t.Run("module replaced by two directories", func(t *testing.T) {
		for name, dirs := range map[string][2]string{
			"allowed first": {"testdata/go/replaced-mit", "testdata/go/replaced-gpl"},
			"allowed last":  {"testdata/go/replaced-gpl", "testdata/go/replaced-mit"},
		} {
			t.Run(name, func(t *testing.T) {
				code, _, stderr := runCheck(t, "-allowlist", realAllowlist, "-shipped", dirs[0], "-shipped", dirs[1])

				assert.Equal(t, exitProblems, code)
				assert.Contains(t, stderr, "licence-check: example.com/forked v1.0.0: licence GPL-3.0 is not allowed, from testdata/licences/gpl3/COPYING, shipped\n")
				assert.Contains(t, stderr, "FAILED: 1 dependency licence problem(s)")
			})
		}
	})
}

func TestLicenceCheck_UnlistedLicenceFails(t *testing.T) {
	code, stdout, stderr := runCheck(t, "-allowlist", realAllowlist,
		"-shipped", "testdata/go/unlisted", "-npm", "testdata/npm/unlisted/package-lock.json")

	assert.Equal(t, exitProblems, code)
	assert.NotContains(t, stdout, "every dependency licence is allowed")
	assert.Contains(t, stderr, "licence-check: example.com/gpl v3.1.4: licence GPL-3.0 is not allowed, from testdata/licences/gpl3/COPYING, shipped\n")
	assert.Contains(t, stderr, "licence-check: argparse 2.0.1: licence Python-2.0 is not allowed, from testdata/npm/unlisted/package-lock.json (node_modules/argparse), shipped\n")
	// AND needs both sides allowed.
	assert.Contains(t, stderr, "licence-check: half 1.0.0: licence MIT AND GPL-2.0-only is not allowed")
	assert.NotContains(t, stderr, "example.com/mit")
	assert.NotContains(t, stderr, "left-pad")
	assert.Contains(t, stderr, "FAILED: 3 dependency licence problem(s)")
}

func TestLicenceCheck_UnknownLicenceFails(t *testing.T) {
	t.Run("no licence file or field", func(t *testing.T) {
		code, _, stderr := runCheck(t, "-allowlist", realAllowlist,
			"-shipped", "testdata/go/unknown", "-npm", "testdata/npm/unknown/package-lock.json")

		assert.Equal(t, exitProblems, code)
		assert.Contains(t, stderr, "licence-check: example.com/nolicence v0.0.1: licence unknown, from testdata/licences/none, shipped\n")
		assert.Contains(t, stderr, "licence-check: nolicence 0.0.1: licence unknown, from testdata/npm/unknown/package-lock.json (node_modules/nolicence), shipped\n")
		assert.Contains(t, stderr, "licence-check: broken 0.0.2: licence MIT OR is not allowed")
	})
	t.Run("module not downloaded is a source error", func(t *testing.T) {
		code, _, stderr := runCheck(t, "-allowlist", realAllowlist, "-shipped", "testdata/go/missing")

		assert.Equal(t, exitSource, code)
		assert.Contains(t, stderr, "example.com/notdownloaded v1.0.0 is needed by the build of testdata/go/missing but has no source directory; run `go mod download` in testdata/go/missing")
		assert.NotContains(t, stderr, "every dependency")
	})
	t.Run("package that could not be loaded is a source error", func(t *testing.T) {
		code, stdout, stderr := runCheck(t, "-allowlist", realAllowlist, "-shipped", "testdata/go/unloaded")

		assert.Equal(t, exitSource, code)
		assert.Contains(t, stderr, "licencecheck: package example.com/unloaded/sub is needed by the build of testdata/go/unloaded but could not be loaded: module lookup disabled by GOPROXY=off\n")
		assert.Contains(t, stderr, "FAILED: 1 source(s) could not be read")
		assert.NotContains(t, stdout+stderr, "every dependency")
	})
	t.Run("unreadable lockfile is a source error", func(t *testing.T) {
		code, _, stderr := runCheck(t, "-allowlist", realAllowlist, "-npm", "testdata/npm/absent/package-lock.json")

		assert.Equal(t, exitSource, code)
		assert.Contains(t, stderr, "licencecheck: reading testdata/npm/absent/package-lock.json")
	})
}

// TestGoCommand_Packages runs the real go command, offline and with an empty
// module cache.
func TestGoCommand_Packages(t *testing.T) {
	check := func(t *testing.T, goMod, source string) (int, string) {
		t.Helper()
		t.Setenv("GOMODCACHE", t.TempDir())
		t.Setenv("GOPROXY", "off")
		// With GOFIPS140 set the go command unpacks a module here; t.TempDir must be able to remove it.
		t.Setenv("GOFLAGS", "-modcacherw")
		t.Setenv("GOWORK", "off")
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "a.go"), []byte(source), 0o600))
		var stdout, stderr bytes.Buffer
		code := run([]string{"-allowlist", realAllowlist, "-shipped", dir}, goCommand{}, &stdout, &stderr)
		return code, stderr.String()
	}
	t.Run("package no module gives", func(t *testing.T) {
		code, stderr := check(t, "module example.com/app\n",
			"package app\n\nimport (\n\t_ \"example.com/dep/sub\"\n\t_ \"fmt\"\n)\n")

		assert.Equal(t, exitSource, code, stderr)
		assert.Contains(t, stderr, "licencecheck: package example.com/dep/sub is needed by the build of ")
		assert.Contains(t, stderr, "FAILED: 1 source(s) could not be read")
	})
	t.Run("no tool directive is no error", func(t *testing.T) {
		code, stderr := check(t, "module example.com/app\n", "package app\n\nimport _ \"fmt\"\n")

		assert.Equal(t, exitOK, code, stderr)
		assert.Empty(t, stderr)
	})
}

// TestGoCommand_UnbuiltModule runs the real go command over a module nothing
// builds from that is downloaded but, as go mod tidy leaves it, has no source
// hash in go.sum: it is checked, and go.mod and go.sum stay as they are.
func TestGoCommand_UnbuiltModule(t *testing.T) {
	const depMod = "module example.com/dep\n\ngo 1.21\n"
	licence, err := os.ReadFile("testdata/licences/gpl3/COPYING")
	require.NoError(t, err)

	proxy := t.TempDir()
	versions := filepath.Join(proxy, "example.com", "dep", "@v")
	require.NoError(t, os.MkdirAll(versions, 0o700))
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for name, body := range map[string]string{"go.mod": depMod, "dep.go": "package dep\n", "COPYING": string(licence)} {
		w, err := zw.Create("example.com/dep@v1.0.0/" + name)
		require.NoError(t, err)
		_, err = w.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	for name, body := range map[string][]byte{
		"v1.0.0.info": []byte(`{"Version": "v1.0.0"}`), "v1.0.0.mod": []byte(depMod), "v1.0.0.zip": archive.Bytes(),
	} {
		require.NoError(t, os.WriteFile(filepath.Join(versions, name), body, 0o600))
	}

	t.Setenv("GOMODCACHE", t.TempDir())
	t.Setenv("GOPROXY", "file://"+filepath.ToSlash(proxy))
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOFLAGS", "-modcacherw")
	t.Setenv("GOWORK", "off")
	dir := t.TempDir()
	goMod := "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n"
	sumFile := filepath.Join(dir, "go.sum")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.go"), []byte("package app\n"), 0o600))
	_, err = goCommand{path: "go"}.run(dir, "mod", "download", "all")
	require.NoError(t, err)
	sums, err := fs.ReadFile(os.DirFS(dir), "go.sum")
	require.NoError(t, err)
	var kept string
	for line := range strings.Lines(string(sums)) {
		if strings.Contains(line, "/go.mod ") {
			kept += line
		}
	}
	require.NotEmpty(t, kept)
	require.NoError(t, os.WriteFile(sumFile, []byte(kept), 0o600))

	var stdout, stderr bytes.Buffer
	code := run([]string{"-allowlist", realAllowlist, "-shipped", dir}, goCommand{}, &stdout, &stderr)

	assert.Equal(t, exitProblems, code)
	assert.Contains(t, stderr.String(), "licence-check: example.com/dep v1.0.0: licence GPL-3.0 is not allowed, from ")
	assert.Contains(t, stderr.String(), ", not in the build\n")
	for file, want := range map[string]string{"go.mod": goMod, "go.sum": kept} {
		got, err := fs.ReadFile(os.DirFS(dir), file)
		require.NoError(t, err)
		assert.Equal(t, want, string(got), file)
	}
}

func TestLicenceCheck_ExceptionNeedsEveryField(t *testing.T) {
	full := map[string]string{
		"dependency": `"argparse"`, "licence": `"Python-2.0"`,
		"linked": `"the JavaScript SDK's dev toolchain"`, "reason": `"decided by the owner"`,
	}
	exceptionJSON := func(drop, empty string) string {
		var parts []string
		for _, k := range []string{"dependency", "licence", "linked", "reason"} {
			switch k {
			case drop:
				continue
			case empty:
				parts = append(parts, `"`+k+`": ""`)
			default:
				parts = append(parts, `"`+k+`": `+full[k])
			}
		}
		return `{"allowed": ["MIT"], "exceptions": [{` + strings.Join(parts, ", ") + `}]}`
	}
	for _, field := range []string{"dependency", "licence", "linked", "reason"} {
		for name, body := range map[string]string{
			"missing " + field: exceptionJSON(field, ""),
			"empty " + field:   exceptionJSON("", field),
		} {
			t.Run(name, func(t *testing.T) {
				_, err := parseAllowlist("a.json", []byte(body))
				var ae *AllowlistError
				require.ErrorAs(t, err, &ae)
				assert.Contains(t, ae.Reason, field+" is empty or missing")

				code, _, stderr := runCheck(t, "-allowlist", writeAllowlist(t, body), "-npm", "testdata/npm/dev/package-lock.json")
				assert.Equal(t, exitSource, code)
				assert.Contains(t, stderr, field+" is empty or missing")
			})
		}
	}
	t.Run("unknown field", func(t *testing.T) {
		body := strings.Replace(exceptionJSON("", ""), `"reason"`, `"owner": "x", "reason"`, 1)
		code, _, stderr := runCheck(t, "-allowlist", writeAllowlist(t, body), "-npm", "testdata/npm/dev/package-lock.json")
		assert.Equal(t, exitSource, code)
		assert.Contains(t, stderr, `unknown field "owner"`)
	})
	t.Run("complete exception lets the dependency through", func(t *testing.T) {
		code, stdout, stderr := runCheck(t, "-allowlist", writeAllowlist(t, exceptionJSON("", "")), "-npm", "testdata/npm/dev/package-lock.json")
		assert.Equal(t, exitOK, code, stderr)
		assert.Contains(t, stdout, "excepted: argparse 2.0.1: licence Python-2.0")
		assert.Contains(t, stdout, "linked in the JavaScript SDK's dev toolchain: decided by the owner")
	})
	t.Run("exception that matches nothing fails", func(t *testing.T) {
		body := strings.Replace(exceptionJSON("", ""), `"Python-2.0"`, `"GPL-3.0-only"`, 1)
		code, _, stderr := runCheck(t, "-allowlist", writeAllowlist(t, body), "-npm", "testdata/npm/dev/package-lock.json")
		assert.Equal(t, exitProblems, code)
		assert.Contains(t, stderr, "exception for argparse with licence GPL-3.0-only matches no dependency")
	})
	t.Run("real allowlist has no exception", func(t *testing.T) {
		list, err := loadAllowlist(realAllowlist)
		require.NoError(t, err)
		assert.Empty(t, list.Exceptions)
		assert.ElementsMatch(t, []string{"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "MPL-2.0"}, list.Allowed)
	})
}

func TestLicenceCheck_BuildOnlyIsMarked(t *testing.T) {
	t.Run("tools module", func(t *testing.T) {
		code, _, stderr := runCheck(t, "-allowlist", realAllowlist, "-build", "testdata/go/tools")
		assert.Equal(t, exitProblems, code, "a build-only problem fails too")
		assert.Contains(t, stderr, "licence-check: example.com/gpl v3.1.4: licence GPL-3.0 is not allowed, from testdata/licences/gpl3/COPYING, build only\n")
	})
	t.Run("dev package", func(t *testing.T) {
		code, _, stderr := runCheck(t, "-allowlist", realAllowlist, "-npm", "testdata/npm/dev/package-lock.json")
		assert.Equal(t, exitProblems, code)
		assert.Contains(t, stderr, "licence-check: argparse 2.0.1: licence Python-2.0 is not allowed, from testdata/npm/dev/package-lock.json (node_modules/argparse), build only\n")
	})
	t.Run("shipped wins over build only", func(t *testing.T) {
		code, _, stderr := runCheck(t, "-allowlist", realAllowlist, "-build", "testdata/go/tools", "-shipped", "testdata/go/unlisted")
		assert.Equal(t, exitProblems, code)
		assert.Contains(t, stderr, "example.com/gpl v3.1.4: licence GPL-3.0 is not allowed, from testdata/licences/gpl3/COPYING, shipped\n")
		assert.NotContains(t, stderr, "build only")
	})
}

// mplText is the parts of the MPL-2.0 text that name a licence: its title,
// section 1.12 and Exhibit A.
const mplText = `Mozilla Public License Version 2.0
==================================

1.12. "Secondary License"
    means either the GNU General Public License, Version 2.0, the GNU
    Lesser General Public License, Version 2.1, the GNU Affero General
    Public License, Version 3.0, or any later versions of those
    licenses.

Exhibit A - Source Code Form License Notice

  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at http://mozilla.org/MPL/2.0/.
`

func TestDetect(t *testing.T) {
	read := func(file string) string {
		data, err := os.ReadFile(file) //#nosec G304 -- a test fixture
		require.NoError(t, err)
		return string(data)
	}
	cases := map[string]struct {
		text string
		want []string
	}{
		"MIT":                 {read("testdata/licences/mit/LICENSE"), []string{"MIT"}},
		"BSD-3 by its clause": {read("testdata/licences/bsd3/LICENSE"), []string{"BSD-3-Clause"}},
		"BSD-2 without it":    {"Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n1. Redistributions of source code must retain the above\ncopyright notice, this list of conditions.", []string{"BSD-2-Clause"}},
		"BSD-4 advertising":   {read("testdata/licences/bsd3/LICENSE") + "\nAll advertising materials mentioning features or use of this software must display", []string{"BSD-4-Clause"}},
		"Apache-2.0":          {read("testdata/licences/apache/LICENSE.txt"), []string{"Apache-2.0"}},
		"ISC":                 {"ISC License\n\nPermission to use, copy, modify, and/or distribute this software for any\npurpose with or without fee is hereby granted", []string{"ISC"}},
		"MPL-2.0 names the GNU licences as secondary": {"Mozilla Public License Version 2.0\n1.12. \"Secondary License\" means either the GNU General Public License, Version 2.0, the GNU Lesser General Public License, Version 2.1, the GNU Affero General Public License", []string{"MPL-2.0"}},
		"GPL-3.0":                       {read("testdata/licences/gpl3/COPYING"), []string{"GPL-3.0"}},
		"GPL-2.0":                       {"GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991", []string{"GPL-2.0"}},
		"LGPL-2.1 names the GPL":        {"GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999\n... the GNU General Public License ...", []string{"LGPL-2.1"}},
		"AGPL-3.0":                      {read("testdata/licences/first/LICENSE"), []string{"AGPL-3.0"}},
		"two licences in a file":        {read("testdata/licences/dual/LICENSE"), []string{"BSD-2-Clause", "MIT"}},
		"case and spacing":              {"PERMISSION   IS HEREBY\tGRANTED, FREE OF CHARGE, TO ANY PERSON\n// obtaining a copy\n// THE ABOVE COPYRIGHT NOTICE AND THIS PERMISSION NOTICE SHALL BE INCLUDED", []string{"MIT"}},
		"ISC without and/or":            {"Permission to use, copy, modify, and distribute this software for any\npurpose with or without fee is hereby granted", []string{"ISC"}},
		"GPL-2.0 names the Library GPL": {"GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\n... the GNU Library General Public License instead ...", []string{"GPL-2.0"}},
		"GPL header":                    {"// under the terms of the GNU General Public License as published by\n// the Free Software Foundation; either version 2 of the License", []string{"GPL-2.0"}},
		"BSD-3 or GPL-2.0 reports both": {"BSD 3-clause:\nRedistribution and use in source and binary forms of libx, with\nor without modification, are permitted provided that the following\nconditions are met:\n1. Redistributions of source code must retain any existing copyright\nnotice.\n3. The name of any author may not be used to endorse or promote\nproducts derived from this software.\n\nGNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\nthe GNU Lesser General Public License, version 2.1", []string{"BSD-3-Clause", "GPL-2.0"}},
		"GPL v2.0 short form":           {"distributed under the terms of the\nGNU General Public License (v2.0 - see below)", []string{"GPL-2.0"}},
		// A restrictive licence that names an allowed one is not the allowed one.
		"BUSL names its change licence":     {"Business Source License 1.1\n\nParameters\n\nChange Date: 2030-01-01\nChange License: Apache License, Version 2.0\n", []string{"BUSL-1.1"}},
		"Commons Clause before MIT":         {"\"Commons Clause\" License Condition v1.0\n\nThe grant of rights under the License will not include the right to Sell the Software.\n\n" + read("testdata/licences/mit/LICENSE"), []string{"Commons-Clause", "MIT"}},
		"Commons Clause before Apache-2.0":  {"\"Commons Clause\" License Condition v1.0\n\n" + read("testdata/licences/apache/LICENSE.txt"), []string{"Apache-2.0", "Commons-Clause"}},
		"SSPL":                              {"Server Side Public License\nVERSION 1, OCTOBER 16, 2018", []string{"SSPL-1.0"}},
		"Elastic License beside Apache-2.0": {"Source code is under the Elastic License 2.0, parts under the\nApache License, Version 2.0", []string{"Elastic-2.0"}},
		// The plain MPL-2.0 text names the GNU licences and is MPL-2.0 only; a
		// GNU text that follows it is a licence of the file.
		"MPL-2.0 plain text":         {mplText, []string{"MPL-2.0"}},
		"MPL-2.0 then GPL-3.0":       {mplText + "\n" + read("testdata/licences/gpl3/COPYING"), []string{"GPL-3.0", "MPL-2.0"}},
		"MPL-2.0 then GPL-2.0":       {mplText + "\n\t\tGNU GENERAL PUBLIC LICENSE\n\t\t   Version 2, June 1991\n", []string{"GPL-2.0", "MPL-2.0"}},
		"MPL-2.0 then LGPL-2.1":      {mplText + "\nGNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999\n", []string{"LGPL-2.1", "MPL-2.0"}},
		"MPL-2.0 then two GNU texts": {mplText + "\nGNU LESSER GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n\nGNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n", []string{"GPL-3.0", "LGPL-3.0", "MPL-2.0"}},
		"no match is unknown":        {"All rights reserved. Do not copy.", []string{licenceUnknown}},
		"empty file is unknown":      {"", []string{licenceUnknown}},
		"copyright line not text":    {"Copyright 2021 Apache License Version 2.0 Holders Inc.", []string{licenceUnknown}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, detect(tc.text))
		})
	}
}

// apacheNotice is the notice the Apache-2.0 appendix says to attach.
const apacheNotice = `Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
`

// TestDetect_Apache accepts Apache-2.0 on its own text or its standard
// notice; a file that only names it, or that adds other terms, is unknown.
func TestDetect_Apache(t *testing.T) {
	data, err := os.ReadFile("testdata/licences/apache/LICENSE.txt")
	require.NoError(t, err)
	text := string(data)
	const lastClause = "\nof your accepting any such warranty or additional liability.\n\nEND OF TERMS AND CONDITIONS\n"
	cases := map[string]struct {
		text string
		want []string
	}{
		"own text":                  {text + lastClause, []string{"Apache-2.0"}},
		"own text with its notice":  {text + lastClause + "\nAPPENDIX: How to apply the Apache License to your work.\n\n" + apacheNotice, []string{"Apache-2.0"}},
		"standard notice":           {"Copyright 2026 Example\n\n" + apacheNotice, []string{"Apache-2.0"}},
		"notice as a comment":       {"// " + strings.ReplaceAll(apacheNotice, "\n", "\n// "), []string{"Apache-2.0"}},
		"notice beside the MIT":     {apacheNotice + "\nPermission is hereby granted, free of charge, to any person obtaining a copy\nThe above copyright notice and this permission notice shall be included", []string{"Apache-2.0", "MIT"}},
		"restrictive text names it": {"Example Source Licence\n\nYou may not use the Software in production. Earlier releases were\nunder the Apache License, Version 2.0, which does not apply here.\n", []string{licenceUnknown}},
		"only its name":             {"Apache License, Version 2.0\n", []string{licenceUnknown}},
		"its title and date only":   {"Terms differ from the Apache License, Version 2.0, January 2004.\n", []string{licenceUnknown}},
		"notice for one part":       {"Proprietary. Copying the Software is prohibited, except its parser, which is\n" + apacheNotice, []string{licenceUnknown}},
		"terms after its own text":  {text + lastClause + "\nThe Software may not be offered as a hosted service.\n", []string{licenceUnknown}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, detect(tc.text))
		})
	}
}

func TestModuleLicence(t *testing.T) {
	ids, files, err := moduleLicence("testdata/licences/none")
	require.NoError(t, err)
	assert.Equal(t, []string{licenceUnknown}, ids)
	assert.Empty(t, files)

	_, _, err = moduleLicence("testdata/licences/absent")
	var le *LicenceFileError
	require.ErrorAs(t, err, &le)

	for name, want := range map[string]bool{
		"LICENSE": true, "LICENCE": true, "COPYING": true, "license.md": true, "LICENSE.txt": true,
		"LICENSE-MIT": true, "COPYING.LESSER": true, "LICENSES": false, "README": false, "licensing.go": false,
		"license.go": false, "license_test.go": false, "LICENSE.json": false,
	} {
		assert.Equal(t, want, isLicenceFile(name), name)
	}
}

func TestSPDXAllowed(t *testing.T) {
	list := allowlist{Allowed: []string{"MIT", "Apache-2.0", "BSD-3-Clause"}}
	cases := map[string]struct {
		expr string
		want bool
		err  bool
	}{
		"single allowed":           {expr: "MIT", want: true},
		"single not allowed":       {expr: "GPL-3.0-only"},
		"case of the id":           {expr: "mit", want: true},
		"OR one side":              {expr: "GPL-2.0-only OR MIT", want: true},
		"OR neither side":          {expr: "GPL-2.0-only OR LGPL-3.0-only"},
		"AND both sides":           {expr: "MIT AND Apache-2.0", want: true},
		"AND one side only":        {expr: "MIT AND GPL-2.0-only"},
		"AND binds tighter":        {expr: "GPL-2.0-only AND LGPL-3.0-only OR MIT", want: true},
		"parentheses":              {expr: "(MIT OR GPL-2.0-only) AND (Apache-2.0 OR LGPL-3.0-only)", want: true},
		"parentheses fail a side":  {expr: "(MIT OR GPL-2.0-only) AND LGPL-3.0-only"},
		"WITH follows its licence": {expr: "Apache-2.0 WITH LLVM-exception", want: true},
		"WITH on a refused one":    {expr: "GPL-2.0-only WITH Classpath-exception-2.0"},
		"empty":                    {expr: "", err: true},
		"dangling OR":              {expr: "MIT OR", err: true},
		"unbalanced":               {expr: "(MIT OR Apache-2.0", err: true},
		"two ids":                  {expr: "MIT Apache-2.0", err: true},
		"WITH nothing":             {expr: "MIT WITH", err: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := spdxAllowed(tc.expr, list.allows)
			if tc.err {
				assert.True(t, errors.Is(err, errSPDXSyntax), "want a syntax error, got %v", err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestUsage(t *testing.T) {
	code, _, stderr := runCheck(t, "-allowlist", realAllowlist)
	assert.Equal(t, exitSource, code)
	assert.Contains(t, stderr, ErrUsage.Error())
}
