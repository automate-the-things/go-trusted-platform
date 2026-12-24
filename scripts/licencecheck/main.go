// Command licencecheck is `make licence-check`: it fails when a Go or
// JavaScript dependency's licence is unknown or not on the allowed list in
// docs/licence-allowlist.json (SPEC row sbom, licence check part).
//
// Which Go modules it checks: for each module directory, every module of the
// build list, as `go list -m -json all` names it. `go list -deps -json ./...
// tool` under the -tags given only tells the use: a module no package is built
// from (a test-only or pruned requirement) is checked too, and marked as
// resolved but not built. The licence is read from the LICENSE, LICENCE or
// COPYING files at the top of the module's directory in the module cache. A
// module not there is downloaded, with no change to go.sum; one that cannot be
// is an error, never a pass.
//
// JavaScript packages are read from a package-lock.json: the license field of
// each installed package, an SPDX expression. A dev package is build only.
//
// A dependency under -shipped goes into what the project ships; one under
// -build (a tools module, a dev package) only builds it. Both fail on a bad
// licence: the mark only informs. First-party modules (-first-party prefix)
// are listed with the licence found and never fail.
//
// Usage:
//
//	licencecheck -allowlist <file> [-go <go command>] [-tags <build tags>]
//	    [-first-party <prefix>] [-shipped <module dir>]... [-build <module dir>]...
//	    [-npm <package-lock.json>]...
//
// Exit status: 0 when every licence is allowed or excepted, 1 when one is
// unknown or not allowed (or an exception matches nothing), 2 when a source
// cannot be read.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	exitOK       = 0
	exitProblems = 1
	exitSource   = 2
	// exitOutput is returned when the report could not be written: a check
	// whose output was lost does not pass.
	exitOutput = 3
)

// reportWriter writes report lines to one stream and keeps the first write
// error; later lines are skipped once a write has failed.
type reportWriter struct {
	w   io.Writer
	err error
}

func (r *reportWriter) printf(format string, args ...any) {
	if r.err != nil {
		return
	}
	_, r.err = fmt.Fprintf(r.w, format, args...)
}

// dirList is a repeatable flag.
type dirList []string

func (d *dirList) String() string { return strings.Join(*d, ",") }

func (d *dirList) Set(v string) error {
	*d = append(*d, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], goCommand{}, os.Stdout, os.Stderr))
}

// options are the parsed flags.
type options struct {
	allowlist  string
	firstParty string
	shipped    dirList
	build      dirList
	npm        dirList
}

// run checks every source given. A goCommand with no path takes its path
// and build tags from the -go and -tags flags.
func run(args []string, src moduleSource, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("licencecheck", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var o options
	flags.StringVar(&o.allowlist, "allowlist", "docs/licence-allowlist.json", "the allowlist file")
	goPath := flags.String("go", "go", "the go command")
	tags := flags.String("tags", "", "build tags for go list -deps")
	flags.StringVar(&o.firstParty, "first-party", "github.com/jeremyhahn/", "module path prefix of first-party modules")
	flags.Var(&o.shipped, "shipped", "a Go module directory whose dependencies are shipped (repeatable)")
	flags.Var(&o.build, "build", "a Go module directory whose dependencies only build the project (repeatable)")
	flags.Var(&o.npm, "npm", "a package-lock.json (repeatable)")
	if err := flags.Parse(args); err != nil {
		return exitSource
	}
	errOut := &reportWriter{w: stderr}
	if flags.NArg() != 0 || len(o.shipped)+len(o.build)+len(o.npm) == 0 {
		errOut.printf("%s\n", ErrUsage)
		return withOutput(exitSource, errOut)
	}
	if g, ok := src.(goCommand); ok && g.path == "" {
		src = goCommand{path: *goPath, tags: *tags}
	}
	list, err := loadAllowlist(o.allowlist)
	if err != nil {
		errOut.printf("%s\n", err)
		return withOutput(exitSource, errOut)
	}
	deps, sourceErrs := collect(src, o)
	return report(deps, sourceErrs, list, stdout, stderr)
}

func withOutput(code int, w *reportWriter) int {
	if w.err != nil {
		return exitOutput
	}
	return code
}

// collect gathers the dependencies of every source, one entry per name,
// version and licence: copies of one version that carry different licences are
// each decided on. Of an entry seen more than once the one with the strongest
// use is kept: a dependency both shipped and build only is shipped.
func collect(src moduleSource, o options) ([]dependency, []error) {
	var deps []dependency
	var errs []error
	type entry struct{ name, version, licence string }
	index := make(map[entry]int)
	add := func(d dependency) {
		key := entry{d.Name, d.Version, d.Licence}
		if i, ok := index[key]; ok {
			if d.Use < deps[i].Use {
				deps[i] = d
			}
			return
		}
		index[key] = len(deps)
		deps = append(deps, d)
	}
	for _, set := range []struct {
		dirs []string
		use  use
	}{{o.shipped, useShipped}, {o.build, useBuildOnly}} {
		for _, dir := range set.dirs {
			found, err := goDependencies(src, dir, o.firstParty, set.use)
			errs = append(errs, err...)
			for _, d := range found {
				add(d)
			}
		}
	}
	for _, file := range o.npm {
		pkgs, err := readLockfile(file)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, p := range pkgs {
			lic := p.Licence
			if lic == "" {
				lic = licenceUnknown
			}
			used := useShipped
			if p.Dev {
				used = useBuildOnly
			}
			add(dependency{Name: p.Name, Version: p.Version, Licence: lic, Source: file + " (" + p.Key + ")", Use: used})
		}
	}
	return deps, errs
}

// goDependencies returns the resolved modules of one module directory with the
// licence of each. built is the use of those a package is built from.
func goDependencies(src moduleSource, dir, firstParty string, built use) ([]dependency, []error) {
	mods, missing, err := resolvedModules(src, dir)
	if err != nil {
		return nil, []error{err}
	}
	errs := missing
	deps := make([]dependency, 0, len(mods))
	for _, m := range mods {
		lic, err := moduleLicence(m.Dir)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		used := built
		if !m.Built {
			used = useNotBuilt
		}
		source := m.Dir
		if len(lic.Files) > 0 {
			source = strings.Join(lic.Files, ", ")
		}
		deps = append(deps, dependency{
			Name: m.Path, Version: m.Version, Licence: strings.Join(lic.IDs, " AND "),
			Source: filepath.Clean(source), Use: used, Terms: lic.Terms,
			FirstParty: firstParty != "" && strings.HasPrefix(m.Path, firstParty),
		})
	}
	return deps, errs
}

// report prints first-party and excepted dependencies on stdout, one line
// per problem and per source error on stderr, and the verdict, and returns
// the exit status.
func report(deps []dependency, sourceErrs []error, list allowlist, stdout, stderr io.Writer) int {
	out, errOut := &reportWriter{w: stdout}, &reportWriter{w: stderr}
	code := writeReport(deps, sourceErrs, list, out, errOut)
	if out.err != nil || errOut.err != nil {
		return exitOutput
	}
	return code
}

func writeReport(deps []dependency, sourceErrs []error, list allowlist, out, errOut *reportWriter) int {
	used := make([]bool, len(list.Exceptions))
	problems := 0
	for _, d := range deps {
		if d.FirstParty {
			out.printf("licence-check: first-party: %s %s: licence %s, from %s, %s: not checked\n", d.Name, d.Version, d.Licence, d.Source, d.Use)
			continue
		}
		v, i := decide(d, list)
		switch v {
		case verdictAllowed:
		case verdictExcepted:
			used[i] = true
			out.printf("licence-check: excepted: %s %s: licence %s, from %s, %s, linked in %s: %s\n", d.Name, d.Version, d.Licence, d.Source, d.Use, list.Exceptions[i].Linked, list.Exceptions[i].Reason)
		case verdictUnknown:
			errOut.printf("licence-check: %s %s: licence unknown, from %s, %s\n", d.Name, d.Version, d.Source, d.Use)
			problems++
		case verdictNotAllowed:
			errOut.printf("licence-check: %s %s: licence %s is not allowed, from %s, %s%s\n", d.Name, d.Version, d.Licence, d.Source, d.Use, d.unidentified())
			problems++
		}
	}
	// An exception that matches nothing is only known when every source was
	// read: with a source missing, its dependency may be the one it names.
	if len(sourceErrs) == 0 {
		for i, e := range list.Exceptions {
			if !used[i] {
				errOut.printf("licence-check: exception for %s with licence %s matches no dependency: remove it\n", e.Dependency, e.Licence)
				problems++
			}
		}
	}
	for _, err := range sourceErrs {
		errOut.printf("%s\n", err)
	}
	switch {
	case len(sourceErrs) > 0:
		errOut.printf("licence-check: FAILED: %d source(s) could not be read\n", len(sourceErrs))
		return exitSource
	case problems > 0:
		errOut.printf("licence-check: FAILED: %d dependency licence problem(s); allowed: %s (docs/licence-allowlist.json)\n", problems, strings.Join(list.Allowed, ", "))
		return exitProblems
	}
	out.printf("licence-check: every dependency licence is allowed or excepted\n")
	return exitOK
}
