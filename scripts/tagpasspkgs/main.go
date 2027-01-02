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

// Command tagpasspkgs prints the packages a repeat run of the unit suite under
// other build tags must run: every test-bearing package but those whose test
// binary is built from the same files as in the main run.
//
//	go run ./scripts/tagpasspkgs -main "TAGS" -tags "OTHER TAGS" \
//		[-exclude REGEXP] [-keep "PKG ..."] ./pkg/... ./cmd/...
//
// It loads the test binaries of the patterns under both tag sets with
// `go list -deps -test` and compares, for each package, the files of every
// package linked into its binary: Go, cgo, C, assembly and embedded files. A
// package is left out only when the two are equal. -exclude drops the packages
// the main run does not run, except those -keep names. Any load error, or a
// repeat run without one package, is a failure and prints no package.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strings"
)

// listFields are the `go list -json` fields that name what a package is built
// from. A field of `listed` that is not here would always compare equal.
const listFields = "ImportPath,Standard,Deps,Module,DefaultGODEBUG,GoFiles,CgoFiles,CFiles,CXXFiles,MFiles,HFiles,FFiles,SFiles," +
	"SwigFiles,SwigCXXFiles,SysoFiles,EmbedFiles,TestGoFiles,TestEmbedFiles,XTestGoFiles,XTestEmbedFiles"

// testSuffix ends the import path of a package's test binary.
const testSuffix = ".test"

// errNoPackages reports a repeat run that would run nothing.
var errNoPackages = errors.New("no package differs between the two tag sets, so the repeat run would run nothing")

// listed is one package of `go list -json`.
type listed struct {
	ImportPath     string
	Standard       bool
	Deps           []string
	DefaultGODEBUG string
	Module         *struct{ Path, Version string }

	files
}

// files are the file lists a package is built from.
type files struct {
	GoFiles, CgoFiles, CFiles, CXXFiles, MFiles, HFiles, FFiles, SFiles []string
	SwigFiles, SwigCXXFiles, SysoFiles, EmbedFiles                      []string
	TestGoFiles, TestEmbedFiles, XTestGoFiles, XTestEmbedFiles          []string
}

// build is what one tag set selects: the test binaries, and for each package
// the text its files and settings compare by.
type build struct {
	binaries map[string][]string
	content  map[string]string
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr, goList); err != nil {
		fmt.Fprintln(os.Stderr, "tagpasspkgs:", err)
		os.Exit(1)
	}
}

// run prints the packages of the repeat run, one per line, to out.
func run(args []string, out, errOut io.Writer, list func(tags string, patterns []string) ([]byte, error)) error {
	fs := flag.NewFlagSet("tagpasspkgs", flag.ContinueOnError)
	fs.SetOutput(errOut)
	mainTags := fs.String("main", "", "build tags of the main run")
	tags := fs.String("tags", "", "build tags of the repeat run")
	exclude := fs.String("exclude", "", "regular expression of the import paths the main run leaves out")
	keep := fs.String("keep", "", "packages, as ./dir, that -exclude does not drop")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("name the package patterns to run")
	}
	if strings.TrimSpace(*mainTags) == "" || strings.TrimSpace(*tags) == "" {
		return errors.New("-main and -tags are required")
	}
	var excludeRe *regexp.Regexp
	if *exclude != "" {
		var err error
		if excludeRe, err = regexp.Compile(*exclude); err != nil {
			return fmt.Errorf("-exclude: %w", err)
		}
	}

	before, err := load(*mainTags, fs.Args(), list)
	if err != nil {
		return err
	}
	after, err := load(*tags, fs.Args(), list)
	if err != nil {
		return err
	}
	kept := strings.Fields(*keep)
	var pkgs []string
	for _, pkg := range differing(before, after) {
		if excludeRe == nil || !excludeRe.MatchString(pkg) || slices.ContainsFunc(kept, func(k string) bool {
			return strings.HasSuffix(pkg, "/"+path.Clean(k))
		}) {
			pkgs = append(pkgs, pkg)
		}
	}
	if len(pkgs) == 0 {
		return errNoPackages
	}
	_, err = fmt.Fprintln(out, strings.Join(pkgs, "\n"))
	return err
}

// goList returns the output of `go list -deps -test -json` for the patterns.
func goList(tags string, patterns []string) ([]byte, error) {
	args := append([]string{"list", "-deps", "-test", "-json=" + listFields, "-tags", tags, "--"}, patterns...)
	cmd := exec.Command("go", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// load reads what the patterns' test binaries are built from under tags.
func load(tags string, patterns []string, list func(string, []string) ([]byte, error)) (build, error) {
	data, err := list(tags, patterns)
	if err != nil {
		return build{}, fmt.Errorf("list the packages with tags %q: %w", tags, err)
	}
	b := build{binaries: map[string][]string{}, content: map[string]string{}}
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var p listed
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return build{}, fmt.Errorf("read the packages listed with tags %q: %w", tags, err)
		}
		content, err := json.Marshal(struct {
			Files   files
			GODEBUG string
			Module  any
		}{p.files, p.DefaultGODEBUG, p.Module})
		if err != nil {
			return build{}, fmt.Errorf("compare %s: %w", p.ImportPath, err)
		}
		b.content[p.ImportPath] = string(content)
		if pkg, ok := strings.CutSuffix(p.ImportPath, testSuffix); ok && !p.Standard {
			b.binaries[pkg] = append([]string{p.ImportPath}, p.Deps...)
		}
	}
	if len(b.binaries) == 0 {
		return build{}, fmt.Errorf("tags %q select no test binary", tags)
	}
	return b, nil
}

// differing returns, sorted, the packages whose test binary under after is not
// proved the same as under before. A package without tests under before is one
// of them; a package without tests under after has nothing to run.
func differing(before, after build) []string {
	var pkgs []string
	for pkg, deps := range after.binaries {
		if !sameBinary(before, after, before.binaries[pkg], deps) {
			pkgs = append(pkgs, pkg)
		}
	}
	slices.Sort(pkgs)
	return pkgs
}

// sameBinary reports whether two test binaries link the same packages, each
// from the same files. A package neither listing describes proves nothing, so
// it counts as a difference; "unsafe" and "C" have no files.
func sameBinary(before, after build, old, deps []string) bool {
	if len(old) != len(deps) {
		return false
	}
	linked := make(map[string]bool, len(old))
	for _, d := range old {
		linked[d] = true
	}
	for _, d := range deps {
		was, okBefore := before.content[d]
		is, okAfter := after.content[d]
		if !linked[d] || !okBefore || !okAfter || was != is {
			return false
		}
	}
	return true
}
