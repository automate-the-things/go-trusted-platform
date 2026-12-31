package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// goModule is the part of one `go list -m -json` entry licence-check reads,
// and of the Module of one `go list -deps -json` package.
type goModule struct {
	Path    string
	Version string
	Dir     string
	Main    bool
	Replace *goModule
	// Unbuilt marks a module of the build list that gives no package to the
	// build: a test-only or pruned requirement.
	Unbuilt bool `json:"-"`
}

// resolved returns the module as the build uses it: a replacement's
// version and directory stand in for the original's.
func (m goModule) resolved() goModule {
	if m.Replace == nil {
		return m
	}
	out := m
	if m.Replace.Version != "" {
		out.Version = m.Replace.Version
	}
	out.Dir = m.Replace.Dir
	if out.Dir == "" {
		out.Dir = m.Dir
	}
	out.Replace = nil
	return out
}

// listedPackage is the part of one `go list -deps -json` entry read: the
// module that gives the package, nil for the standard library and for a
// package that could not be loaded, which has an Error instead.
type listedPackage struct {
	ImportPath string
	Module     *goModule
	Standard   bool
	Error      *packageError
}

// packageError is the part of a listed package's Error read.
type packageError struct {
	Err string
}

// moduleSource answers the two questions licence-check asks the go command
// about a module directory.
type moduleSource interface {
	// Modules is `go list -m -json all`: the whole build list, with the
	// directory of every module that is downloaded.
	Modules(dir string) ([]goModule, error)
	// Packages is `go list -deps -json ./... tool`: every package the
	// module's own packages and its tools build from.
	Packages(dir string) ([]listedPackage, error)
}

// goCommand is the moduleSource that runs the go command.
type goCommand struct {
	path string
	tags string
}

// Modules lists over a copy of go.mod and go.sum with -mod=mod. Without that
// flag the go command names no directory for a downloaded module whose source
// has no hash in go.sum, as a module nothing builds from has none; the copy
// keeps the lines -mod=mod may write out of the module's own files.
func (g goCommand) Modules(dir string) (mods []goModule, err error) {
	tmp, err := os.MkdirTemp("", "licencecheck")
	if err != nil {
		return nil, &ModuleFileError{Dir: dir, Err: err}
	}
	defer func() {
		if rmErr := os.RemoveAll(tmp); rmErr != nil && err == nil {
			mods, err = nil, &ModuleFileError{Dir: dir, Err: rmErr}
		}
	}()
	for _, name := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(filepath.Join(dir, name)) //#nosec G304 -- a module directory the Makefile names
		if name == "go.sum" && errors.Is(err, os.ErrNotExist) {
			continue // a module without dependencies has none
		}
		if err != nil {
			return nil, &ModuleFileError{Dir: dir, Err: err}
		}
		if err := os.WriteFile(filepath.Join(tmp, name), data, 0o600); err != nil {
			return nil, &ModuleFileError{Dir: dir, Err: err}
		}
	}
	out, err := g.run(dir, "list", "-e", "-mod=mod", "-modfile="+filepath.Join(tmp, "go.mod"), "-m", "-json", "all")
	if err != nil {
		return nil, err
	}
	return decodeStream[goModule](dir, bytes.NewReader(out))
}

// Packages lists with -e so a package whose module is not downloaded still
// names its module instead of ending the listing; the module then has no
// Dir and is reported. The tool pattern names a tools module's tool
// directives; in a module without one it matches nothing.
func (g goCommand) Packages(dir string) ([]listedPackage, error) {
	args := []string{"list", "-e", "-deps", "-json=ImportPath,Module,Standard,Error"}
	if g.tags != "" {
		args = append(args, "-tags", g.tags)
	}
	out, err := g.run(dir, append(args, "./...", "tool")...)
	if err != nil {
		return nil, err
	}
	return decodeStream[listedPackage](dir, bytes.NewReader(out))
}

func (g goCommand) run(dir string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(g.path, args...) //#nosec G204 -- the go command and the build tags come from the Makefile
	cmd.Dir = dir
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, &GoCommandError{Dir: dir, Args: args, Stderr: stderr.String(), Err: err}
	}
	return stdout.Bytes(), nil
}

// decodeStream decodes the stream of JSON objects `go list -json` prints.
func decodeStream[T any](dir string, r io.Reader) ([]T, error) {
	var out []T
	dec := json.NewDecoder(r)
	for {
		var v T
		err := dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, &ListOutputError{Dir: dir, Err: err}
		}
		out = append(out, v)
	}
}

// resolvedModules returns every module of the build list, sorted by path,
// without the main module. A module that gives no package to the build (a
// test-only or pruned requirement) is marked Unbuilt. A module without a
// source directory is an error: its licence cannot be read. So is a package that is
// neither of a module nor of the standard library: it could not be loaded,
// and what it belongs to is not known.
func resolvedModules(src moduleSource, dir string) ([]goModule, []error, error) {
	all, err := src.Modules(dir)
	if err != nil {
		return nil, nil, err
	}
	pkgs, err := src.Packages(dir)
	if err != nil {
		return nil, nil, err
	}
	byPath := make(map[string]goModule, len(all))
	for _, m := range all {
		m.Unbuilt = true
		byPath[m.Path] = m
	}
	var missing []error
	for _, p := range pkgs {
		if p.Module == nil {
			if !p.Standard {
				e := &PackageNotLoadedError{ModuleDir: dir, ImportPath: p.ImportPath}
				if p.Error != nil {
					e.Reason = p.Error.Err
				}
				missing = append(missing, e)
			}
			continue
		}
		m, ok := byPath[p.Module.Path]
		if !ok {
			m = *p.Module
		}
		m.Unbuilt = false
		byPath[p.Module.Path] = m
	}
	var mods []goModule
	for _, m := range byPath {
		if m.Main {
			continue
		}
		r := m.resolved()
		if r.Dir == "" {
			missing = append(missing, &ModuleNotDownloadedError{ModuleDir: dir, Module: r.Path, Version: r.Version, Unbuilt: r.Unbuilt})
			continue
		}
		mods = append(mods, r)
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].Path < mods[j].Path })
	sort.Slice(missing, func(i, j int) bool { return missing[i].Error() < missing[j].Error() })
	return mods, missing, nil
}

// lockfile is the part of an npm package-lock.json (lockfileVersion 2 or 3)
// licence-check reads.
type lockfile struct {
	Packages map[string]lockPackage `json:"packages"`
}

type lockPackage struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	License json.RawMessage `json:"license"`
	Dev     bool            `json:"dev"`
	Link    bool            `json:"link"`
}

// npmPackage is one third-party package of a lockfile.
type npmPackage struct {
	Name    string
	Version string
	// Licence is the SPDX expression of the license field, empty when the
	// field is missing or not a string.
	Licence string
	Dev     bool
	Key     string
}

// readLockfile returns the installed packages of a package-lock.json,
// sorted by key. The root entry (key "") is the project itself and links
// point at first-party workspace directories; neither is a dependency.
func readLockfile(file string) ([]npmPackage, error) {
	data, err := os.ReadFile(file) //#nosec G304 -- a lockfile the Makefile names
	if err != nil {
		return nil, &LockfileError{File: file, Err: err}
	}
	var lock lockfile
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, &LockfileError{File: file, Err: err}
	}
	if lock.Packages == nil {
		return nil, &LockfileError{File: file, Err: errors.New("no packages object: only lockfileVersion 2 and 3 are read")}
	}
	var pkgs []npmPackage
	for key, p := range lock.Packages {
		if key == "" || p.Link {
			continue
		}
		name := p.Name
		if name == "" {
			name = key
			if i := strings.LastIndex(key, "node_modules/"); i >= 0 {
				name = key[i+len("node_modules/"):]
			}
		}
		pkgs = append(pkgs, npmPackage{Name: name, Version: p.Version, Licence: licenceField(p.License), Dev: p.Dev, Key: key})
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Key < pkgs[j].Key })
	return pkgs, nil
}

// licenceField returns the license field when it is a string, or the type
// of the old {"type": ...} object form; anything else is empty.
func licenceField(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var obj struct{ Type string }
	if json.Unmarshal(raw, &obj) == nil {
		return strings.TrimSpace(obj.Type)
	}
	return ""
}
