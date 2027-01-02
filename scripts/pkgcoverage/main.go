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

// Command pkgcoverage holds the statement coverage of each package.
//
//	go run ./scripts/pkgcoverage -profile coverage.out -floors floors.tsv -min 90 [-total 80]
//	go run ./scripts/pkgcoverage -profile coverage.out -floors floors.tsv -min 90 -raise
//
// Every package of the profile needs -min percent, or, when the floors file
// names it, the percentage recorded there. A floors entry fails when its
// package is not in the profile or when it is not below -min, since it then
// holds nothing. -total also checks the whole profile.
//
// -raise rewrites the floors file from the profile: a floor goes up to the
// measured whole percent, never down; a package at -min loses its line; and a
// package below -min without a line gets one. Review a line it adds: a new
// package belongs at -min. It writes the file when there is none yet; the check
// refuses a missing file.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

// floorsHeader starts the floors file.
const floorsHeader = "# The packages below the coverage minimum, each with the percent it must keep.\n" +
	"# `make check-coverage` reads it; `make coverage-floors` raises it (#4110).\n"

// count is the statements of one package.
type count struct{ covered, total int }

// below reports whether the covered share is under percent.
func (c count) below(percent int) bool { return c.covered*100 < percent*c.total }

// String renders the share with one decimal, rounded down, so a share under a
// floor never prints as the floor.
func (c count) String() string {
	tenths := c.covered * 1000 / c.total
	return fmt.Sprintf("%d.%d%%", tenths/10, tenths%10)
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "pkgcoverage:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("pkgcoverage", flag.ContinueOnError)
	profile := fs.String("profile", "", "coverage profile of the unit run")
	floorsFile := fs.String("floors", "", "tab separated package and percent, for each package below -min")
	minimum := fs.Int("min", 0, "percent each package needs")
	total := fs.Int("total", 0, "percent the whole profile needs")
	raise := fs.Bool("raise", false, "raise the floors to the profile instead of checking it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *profile == "" || *floorsFile == "" || fs.NArg() != 0 {
		return errors.New("-profile and -floors are required, and there are no arguments")
	}
	if *minimum < 1 || *minimum > 100 || *total < 0 || *total > 100 {
		return errors.New("-min is a percent from 1 to 100, and -total from 0 to 100")
	}
	pkgs, err := readFile(*profile, readProfile)
	if err != nil {
		return err
	}
	floors, err := readFile(*floorsFile, readFloors)
	if err != nil && (!*raise || !errors.Is(err, os.ErrNotExist)) {
		return err
	}
	if *raise {
		if err := os.WriteFile(*floorsFile, []byte(render(raised(pkgs, floors, *minimum))), 0o644); err != nil {
			return fmt.Errorf("write the floors: %w", err)
		}
		return nil
	}
	if problems := check(pkgs, floors, *minimum, *total); len(problems) > 0 {
		return fmt.Errorf("coverage is not held:\n  %s", strings.Join(problems, "\n  "))
	}
	_, err = fmt.Fprintf(out, "coverage %s: %d packages hold %d%% or their floor (%d floors)\n", sum(pkgs), len(pkgs), *minimum, len(floors))
	return err
}

// readFile opens name and reads it with read.
func readFile[T any](name string, read func(io.Reader) (T, error)) (T, error) {
	var zero T
	f, err := os.Open(name)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	v, err := read(f)
	if err != nil {
		return zero, fmt.Errorf("%s:%w", name, err)
	}
	return v, nil
}

// readProfile sums a coverage profile by package. A block that several test
// binaries report counts once, and is covered when one of them ran it.
func readProfile(r io.Reader) (map[string]count, error) {
	type block struct {
		statements int
		covered    bool
	}
	blocks := map[string]block{}
	lines := bufio.NewScanner(r)
	n := 0
	for lines.Scan() {
		n++
		line := lines.Text()
		if strings.HasPrefix(line, "mode: ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || !strings.Contains(fields[0], ".go:") {
			return nil, fmt.Errorf("%d: %q is no coverage block", n, line)
		}
		statements, err := strconv.Atoi(fields[1])
		if err != nil {
			return nil, fmt.Errorf("%d: statements: %w", n, err)
		}
		hits, err := strconv.ParseUint(fields[2], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%d: count: %w", n, err)
		}
		blocks[fields[0]] = block{statements, hits > 0 || blocks[fields[0]].covered}
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("%d: %w", n, err)
	}
	pkgs := map[string]count{}
	for at, b := range blocks {
		if b.statements == 0 {
			continue
		}
		file, _, _ := strings.Cut(at, ":")
		c := pkgs[path.Dir(file)]
		c.total += b.statements
		if b.covered {
			c.covered += b.statements
		}
		pkgs[path.Dir(file)] = c
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("%d: the profile holds no statement", n)
	}
	return pkgs, nil
}

// readFloors reads the floors file: a package, a tab and a whole percent.
func readFloors(r io.Reader) (map[string]int, error) {
	floors := map[string]int{}
	lines := bufio.NewScanner(r)
	n := 0
	for lines.Scan() {
		n++
		line := lines.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pkg, value, ok := strings.Cut(line, "\t")
		floor, err := strconv.Atoi(value)
		if !ok || pkg == "" || err != nil || floor < 0 || floor > 100 {
			return nil, fmt.Errorf("%d: %q is no package, tab and whole percent", n, line)
		}
		if _, twice := floors[pkg]; twice {
			return nil, fmt.Errorf("%d: %s has two floors", n, pkg)
		}
		floors[pkg] = floor
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("%d: %w", n, err)
	}
	return floors, nil
}

// check returns what is wrong, by package.
func check(pkgs map[string]count, floors map[string]int, minimum, total int) []string {
	var problems []string
	for _, pkg := range slices.Sorted(maps.Keys(pkgs)) {
		c := pkgs[pkg]
		need := minimum
		if floor, ok := floors[pkg]; ok {
			need = min(floor, minimum)
		}
		if c.below(need) {
			problems = append(problems, fmt.Sprintf("%s: %s of its statements are covered, it needs %d%%", pkg, c, need))
		}
	}
	for _, pkg := range slices.Sorted(maps.Keys(floors)) {
		if _, ok := pkgs[pkg]; !ok {
			problems = append(problems, pkg+": it has a floor but is not in the coverage run; delete its line, or run it")
		} else if floors[pkg] >= minimum {
			problems = append(problems, fmt.Sprintf("%s: its floor of %d%% is not below the minimum of %d%%; delete its line", pkg, floors[pkg], minimum))
		}
	}
	if all := sum(pkgs); all.below(total) {
		problems = append(problems, fmt.Sprintf("total: %s of the statements are covered, the run needs %d%%", all, total))
	}
	return problems
}

// raised returns the floors after the run pkgs.
func raised(pkgs map[string]count, floors map[string]int, minimum int) map[string]int {
	next := map[string]int{}
	for pkg, c := range pkgs {
		if c.below(minimum) {
			next[pkg] = min(max(floors[pkg], c.covered*100/c.total), minimum-1)
		}
	}
	return next
}

// render writes the floors file, sorted by package.
func render(floors map[string]int) string {
	var b strings.Builder
	b.WriteString(floorsHeader)
	for _, pkg := range slices.Sorted(maps.Keys(floors)) {
		fmt.Fprintf(&b, "%s\t%d\n", pkg, floors[pkg])
	}
	return b.String()
}

// sum adds the packages up.
func sum(pkgs map[string]count) count {
	var all count
	for _, c := range pkgs {
		all.covered += c.covered
		all.total += c.total
	}
	return all
}
