package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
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
	// reason is why the go command could not download the module, empty when
	// it could or was not asked to.
	reason string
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
	out.reason = m.Replace.reason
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
	// Modules is `go list -m -json all`: the whole build list, each module
	// with its source directory when it can be had.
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

// Modules lists the build list and downloads the modules it gives no source
// directory for: the go command names none for a module that is not in the
// module cache, or that go.sum has only the go.mod hash of because no package
// is built from it.
func (g goCommand) Modules(dir string) ([]goModule, error) {
	out, err := g.run(dir, "list", "-e", "-m", "-json", "all")
	if err != nil {
		return nil, err
	}
	mods, err := decodeStream[goModule](dir, bytes.NewReader(out))
	if err != nil {
		return nil, err
	}
	if err := g.download(mods); err != nil {
		return nil, err
	}
	return mods, nil
}

// downloadedModule is the part of one `go mod download -json` entry read.
type downloadedModule struct {
	Path    string
	Version string
	Dir     string
	Error   string
}

// download fills in the source directory of each module without one, or the
// reason there is none. It runs outside any module: inside one the go command
// would add the modules to its go.sum.
func (g goCommand) download(mods []goModule) error {
	wanted := make(map[string][]*goModule)
	args := []string{"mod", "download", "-json"}
	for i := range mods {
		m := &mods[i]
		if m.Main {
			continue
		}
		if m.Replace != nil {
			m = m.Replace
		}
		if m.Dir != "" || m.Version == "" {
			continue
		}
		key := m.Path + "@" + m.Version
		if wanted[key] == nil {
			args = append(args, key)
		}
		wanted[key] = append(wanted[key], m)
	}
	if len(wanted) == 0 {
		return nil
	}
	tmp, err := os.MkdirTemp("", "licencecheck")
	if err != nil {
		return &DownloadDirError{Err: err}
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	// The go command fails when one module does, and still prints an entry for
	// each: only a run that printed none is an error of the run.
	out, runErr := g.run(tmp, args...)
	got, err := decodeStream[downloadedModule](tmp, bytes.NewReader(out))
	if err != nil {
		return err
	}
	if len(got) == 0 && runErr != nil {
		return runErr
	}
	for _, d := range got {
		for _, m := range wanted[d.Path+"@"+d.Version] {
			m.Dir, m.reason = d.Dir, d.Error
		}
	}
	return nil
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
	cmd.Env = append(os.Environ(), "GOWORK=off")
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), &GoCommandError{Dir: dir, Args: args, Stderr: stderr.String(), Err: err}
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

// listedModule is a module of the build list. Built tells whether it gives a
// package to the build.
type listedModule struct {
	goModule
	Built bool
}

// resolvedModules returns every module of the build list, sorted by path,
// without the main module. A module nothing is built from (a test-only or
// pruned requirement) is resolved all the same, so it is listed too, marked
// as not built. A module without a source directory is an error: its licence
// cannot be read. So is a package that is neither of a module nor of the
// standard library: it could not be loaded, and what it belongs to is not
// known.
func resolvedModules(src moduleSource, dir string) ([]listedModule, []error, error) {
	all, err := src.Modules(dir)
	if err != nil {
		return nil, nil, err
	}
	pkgs, err := src.Packages(dir)
	if err != nil {
		return nil, nil, err
	}
	byPath := make(map[string]listedModule, len(all))
	for _, m := range all {
		byPath[m.Path] = listedModule{goModule: m}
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
			m.goModule = *p.Module
		}
		m.Built = true
		byPath[p.Module.Path] = m
	}
	var mods []listedModule
	for _, m := range byPath {
		if m.Main {
			continue
		}
		m.goModule = m.resolved()
		if m.Dir == "" {
			missing = append(missing, &ModuleNotDownloadedError{ModuleDir: dir, Module: m.Path, Version: m.Version, Reason: m.reason})
			continue
		}
		mods = append(mods, m)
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
