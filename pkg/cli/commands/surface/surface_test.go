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

package surface

// The guards of two public surfaces of docs/public-surface/surfaces.yaml
// (SPEC row public-surface-stability, docs/plans/2993.md slice 4):
//
//   - platformctl-commands (guard cli-command-golden): every command of the
//     tree pkg/cli/commands/root.go builds, with its flags, their types and defaults, is
//     written to testdata/commands.golden;
//   - platformctl-json-output (guard cli-json-golden): the JSON field names
//     and types of every result a command prints are written to one file
//     per package under testdata/output/.
//
// A renamed command, flag or JSON field is then a reviewed diff of a golden
// file. Table output is for people and is not guarded.
//
// Rewrite the goldens from the code, then review and commit the diff:
//
//	go test -count=1 -tags "$(make -s print-build-tags)" \
//	  -run '^(TestCommandTree_MatchesGolden|TestJSONOutput_MatchesGolden|TestJSONOutput_EveryPrintedTypeIsListed)$' \
//	  ./pkg/cli/commands/surface -args -update
//
// The command tree depends on the build tags, so each golden records the tag
// set it was written under. A test binary built with another set (the FIPS,
// no-OPA or no-kubernetes legs) skips the comparison; the Makefile's default
// set (make print-build-tags) must equal the recorded one, so a change of
// the tag set without a rewrite fails.

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	// Its init builds the tree and sets commandtree.Root.
	_ "github.com/jeremyhahn/go-trusted-platform/pkg/cli/commands"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli/commands/internal/commandtree"
)

var updateSurface = flag.Bool("update", false, "rewrite the public-surface golden files of platformctl (testdata/commands.golden, testdata/output/) from the code")

const (
	surfaceModulePath   = "github.com/jeremyhahn/go-trusted-platform"
	surfaceCLIPackage   = surfaceModulePath + "/pkg/cli/commands"
	commandsGoldenPath  = "testdata/commands.golden"
	jsonGoldenDir       = "testdata/output"
	goldenTagsPrefix    = "# build tags: "
	cliPrinterPrint     = "(*" + surfaceModulePath + "/pkg/cli.Printer).Print"
	cliBaseOutput       = "(*" + surfaceModulePath + "/pkg/cli.BaseCommand).Output"
	cliTableData        = surfaceModulePath + "/pkg/cli.TableData"
	jsonEncoderEncode   = "(*encoding/json.Encoder).Encode"
	jsonNewEncoder      = "encoding/json.NewEncoder"
	surfaceRewriteUsage = "rewrite with: go test -count=1 -tags \"$(make -s print-build-tags)\" -run '^(TestCommandTree_MatchesGolden|TestJSONOutput_MatchesGolden|TestJSONOutput_EveryPrintedTypeIsListed)$' ./pkg/cli/commands/surface -args -update, then review the diff"
)

// machineDependentFlags are the flags whose default the machine decides:
// the golden carries the placeholder, never the value. Each must exist.
var machineDependentFlags = map[string]string{
	"platformctl iso test all --cpus":           "<host cpu count>",
	"platformctl iso test boot --cpus":          "<host cpu count>",
	"platformctl iso test client-server --cpus": "<host cpu count, at most 8>",
	"platformctl iso test firstboot --cpus":     "<host cpu count>",
	"platformctl iso test install --cpus":       "<host cpu count>",
	"platformctl iso test pxe --cpus":           "<host cpu count>",
}

// TestCommandTree_MatchesGolden compares every command of the platformctl
// tree, with its aliases, flags, flag types and defaults, with
// testdata/commands.golden.
//
// Public surface guard: cli-command-golden.
func TestCommandTree_MatchesGolden(t *testing.T) {
	tags := surfaceTagGate(t, commandsGoldenPath)
	if os.Getenv(commandTreeChildEnv) == "" {
		runCommandTreeChild(t)
		return
	}
	got, err := commandTreeText(commandtree.Root, tags)
	if err != nil {
		t.Fatal(err)
	}
	compareGolden(t, commandsGoldenPath, got)
}

// commandTreeChildEnv marks the child process of the test binary that
// compares the command tree.
const commandTreeChildEnv = "SURFACE_COMMAND_TREE_CHILD"

// runCommandTreeChild runs TestCommandTree_MatchesGolden in a child process
// of the test binary without any PLATFORMCTL_* variable or NO_COLOR:
// pkg/cli/commands reads them for flag defaults in its init, before a test
// could clear them, so the parent's tree depends on the environment.
func runCommandTreeChild(t *testing.T) {
	t.Helper()
	args := []string{"-test.run=^TestCommandTree_MatchesGolden$", "-test.count=1", "-test.v=true"}
	if *updateSurface {
		args = append(args, "-update")
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(surfaceChildEnv(os.Environ()), commandTreeChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the command tree comparison, run without PLATFORMCTL_* and NO_COLOR, failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestCommandTree_MatchesGolden") {
		t.Fatalf("the command tree comparison did not run in the child process:\n%s", out)
	}
}

// surfaceChildEnv is env without the variables that change platformctl's
// flag defaults.
func surfaceChildEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "PLATFORMCTL_") || name == "NO_COLOR" || name == commandTreeChildEnv {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// TestCommandTree_IgnoresEnvironment: the comparison passes with an
// environment that changes a flag default.
func TestCommandTree_IgnoresEnvironment(t *testing.T) {
	surfaceTagGate(t, commandsGoldenPath)
	if *updateSurface {
		t.Skip("the goldens are being rewritten")
	}
	t.Setenv("PLATFORMCTL_OUTPUT", "json")
	t.Setenv("NO_COLOR", "1")
	runCommandTreeChild(t)
}

// TestJSONOutput_MatchesGolden compares the JSON field names and types of
// every result listed in testdata/output/ with the types the code prints.
//
// Public surface guard: cli-json-golden.
func TestJSONOutput_MatchesGolden(t *testing.T) {
	tags := surfaceTagGate(t, commandsGoldenPath)
	a := loadJSONSurface(t, tags)
	if *updateSurface {
		writeJSONGoldens(t, a, tags)
		return
	}
	golden := readJSONGoldens(t)
	for _, file := range sortedKeys(golden) {
		listed := golden[file].prints
		got := a.render(file, listed, tags)
		want := golden[file].text
		if shapeSection(got) != shapeSection(want) {
			t.Errorf("%s/%s: the JSON shape of a printed result changed:\n%s\n%s", jsonGoldenDir, file, lineDiff(shapeSection(want), shapeSection(got)), surfaceRewriteUsage)
		}
	}
}

// TestJSONOutput_EveryPrintedTypeIsListed fails on a result a command
// prints whose type is in no file of testdata/output/, on a listed result
// no command prints any more, and on a print whose type the analysis cannot
// name.
func TestJSONOutput_EveryPrintedTypeIsListed(t *testing.T) {
	tags := surfaceTagGate(t, commandsGoldenPath)
	a := loadJSONSurface(t, tags)
	for _, u := range a.unresolved {
		t.Errorf("a printed value whose type is not known statically: %s; print a named type, or a variable assigned only named types", u)
	}
	if *updateSurface {
		writeJSONGoldens(t, a, tags)
		return
	}
	golden := readJSONGoldens(t)
	files := map[string]bool{}
	for f := range golden {
		files[f] = true
	}
	for f := range a.byFile {
		files[f] = true
	}
	for _, file := range sortedKeys(files) {
		listed := map[string]bool{}
		if g, ok := golden[file]; ok {
			for _, p := range g.prints {
				listed[p] = true
			}
		}
		printed := a.byFile[file]
		for _, name := range sortedKeys(printed) {
			if !listed[name] {
				t.Errorf("%s/%s does not list the printed result %q (printed at %s); %s", jsonGoldenDir, file, name, printed[name].pos, surfaceRewriteUsage)
			}
		}
		for _, name := range sortedKeys(listed) {
			if _, ok := printed[name]; !ok {
				t.Errorf("%s/%s lists %q, which no command prints any more; %s", jsonGoldenDir, file, name, surfaceRewriteUsage)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Build tags.

// surfaceTagGate returns the build tags of this test binary. It fails when
// the Makefile's default tag set differs from the one the golden recorded,
// and skips when this binary was built with another set than the golden's.
func surfaceTagGate(t *testing.T, golden string) []string {
	t.Helper()
	running, err := runningBuildTags()
	if err != nil {
		t.Fatal(err)
	}
	makeTags, err := makefileBuildTags()
	if err != nil {
		t.Fatal(err)
	}
	if *updateSurface {
		if !sameTags(running, makeTags) {
			t.Fatalf("rewrite the goldens under the Makefile's tags %q; this test binary has %q", strings.Join(makeTags, " "), strings.Join(running, " "))
		}
		return running
	}
	recorded, err := goldenTags(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !sameTags(recorded, makeTags) {
		t.Fatalf("%s was written under the build tags %q, but make print-build-tags now prints %q; %s", golden, strings.Join(recorded, " "), strings.Join(makeTags, " "), surfaceRewriteUsage)
	}
	if !sameTags(running, recorded) {
		t.Skipf("this test binary has the build tags %q; the goldens are written under %q", strings.Join(running, " "), strings.Join(recorded, " "))
	}
	return running
}

func runningBuildTags() ([]string, error) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil, errors.New("the test binary carries no build info, so its build tags are unknown")
	}
	for _, s := range info.Settings {
		if s.Key == "-tags" {
			return normalTags(strings.Split(s.Value, ",")), nil
		}
	}
	return nil, nil
}

func buildFlagSet(key string) bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range info.Settings {
		if s.Key == key {
			return s.Value == "true"
		}
	}
	return false
}

// makefileBuildTags runs make print-build-tags with no WITH_* knob, so it
// prints the repository's default set whatever the job's environment.
func makefileBuildTags() ([]string, error) {
	root, err := surfaceRepoRoot()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("make", "-s", "--no-print-directory", "print-build-tags")
	cmd.Dir = root
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "WITH_") || strings.HasPrefix(key, "MAKE") || key == "MFLAGS" || key == "BUILD_TAGS" || key == "GO_BUILD_TAGS" {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("make print-build-tags in %s: %w: %s", root, err, strings.TrimSpace(stderr.String()))
	}
	return normalTags(strings.Fields(string(out))), nil
}

func goldenTags(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w; %s", path, err, surfaceRewriteUsage)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, goldenTagsPrefix); ok {
			return normalTags(strings.Fields(rest)), nil
		}
	}
	return nil, fmt.Errorf("%s has no %q line; %s", path, strings.TrimSpace(goldenTagsPrefix), surfaceRewriteUsage)
}

func normalTags(tags []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		out = append(out, tag)
	}
	sort.Strings(out)
	return out
}

func sameTags(a, b []string) bool {
	return strings.Join(a, " ") == strings.Join(b, " ")
}

func surfaceRepoRoot() (string, error) {
	root, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return "", fmt.Errorf("the repository root %s has no go.mod: %w", root, err)
	}
	return root, nil
}

// ---------------------------------------------------------------------------
// Golden files.

func goldenHeader(guard, what string, tags []string) string {
	return "# Public surface guard " + guard + " (docs/public-surface/surfaces.yaml).\n" +
		"# " + what + "\n" +
		"# Written by the tests of pkg/cli/commands/surface with -update; review the diff.\n" +
		goldenTagsPrefix + strings.Join(tags, " ") + "\n"
}

func compareGolden(t *testing.T, path, got string) {
	t.Helper()
	if *updateSurface {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v; %s", path, err, surfaceRewriteUsage)
	}
	if string(want) != got {
		t.Errorf("%s differs from the code:\n%s\n%s", path, lineDiff(string(want), got), surfaceRewriteUsage)
	}
}

// lineDiff names the lines only the golden has (removed) and the lines only
// the code has (added), in order.
func lineDiff(want, got string) string {
	count := func(s string) map[string]int {
		m := map[string]int{}
		for _, l := range strings.Split(s, "\n") {
			m[l]++
		}
		return m
	}
	var b strings.Builder
	const limit = 60
	n := 0
	emit := func(prefix, text string, other map[string]int) {
		for _, l := range strings.Split(text, "\n") {
			if other[l] > 0 {
				other[l]--
				continue
			}
			if n < limit {
				fmt.Fprintf(&b, "%s %s\n", prefix, l)
			}
			n++
		}
	}
	emit("removed:", want, count(got))
	emit("added:  ", got, count(want))
	if n > limit {
		fmt.Fprintf(&b, "... and %d more lines\n", n-limit)
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// The command tree.

var envInUsage = regexp.MustCompile(`\benv ([A-Z][A-Z0-9_]*)`)

// commandTreeText writes each command of the tree under root, depth first
// in name order, and its own flags in name order.
func commandTreeText(root *cobra.Command, tags []string) (string, error) {
	// Cobra adds the help command and the help and version flags when a
	// command first runs; add them now so the tree does not depend on
	// which test ran first.
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	var b strings.Builder
	b.WriteString(goldenHeader("cli-command-golden", "Every platformctl command, its aliases, and its own flags with their types and defaults.", tags))
	found := map[string]bool{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.InitDefaultHelpFlag()
		c.InitDefaultVersionFlag()
		b.WriteString("\ncommand " + c.CommandPath())
		if len(c.Aliases) > 0 {
			aliases := append([]string(nil), c.Aliases...)
			sort.Strings(aliases)
			b.WriteString(" aliases=" + strings.Join(aliases, ","))
		}
		if c.Hidden {
			b.WriteString(" hidden")
		}
		if c.Deprecated != "" {
			b.WriteString(" deprecated")
		}
		b.WriteString("\n")
		var flags []*pflag.Flag
		c.LocalFlags().VisitAll(func(f *pflag.Flag) { flags = append(flags, f) })
		sort.Slice(flags, func(i, j int) bool { return flags[i].Name < flags[j].Name })
		for _, f := range flags {
			key := c.CommandPath() + " --" + f.Name
			def := f.DefValue
			if p, ok := machineDependentFlags[key]; ok {
				found[key] = true
				def = p
			} else {
				def = machinePlaceholders(f, def)
			}
			b.WriteString("  flag --" + f.Name)
			if f.Shorthand != "" {
				b.WriteString(" -" + f.Shorthand)
			}
			b.WriteString(" " + f.Value.Type() + " default=" + strconv.Quote(def))
			if c.PersistentFlags().Lookup(f.Name) != nil {
				b.WriteString(" persistent")
			}
			if f.Hidden {
				b.WriteString(" hidden")
			}
			if f.Deprecated != "" {
				b.WriteString(" deprecated")
			}
			if req := f.Annotations[cobra.BashCompOneRequiredFlag]; len(req) == 1 && req[0] == "true" {
				b.WriteString(" required")
			}
			b.WriteString("\n")
		}
		children := append([]*cobra.Command(nil), c.Commands()...)
		sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
		for _, child := range children {
			walk(child)
		}
	}
	walk(root)
	var missing []string
	for key := range machineDependentFlags {
		if !found[key] {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return "", fmt.Errorf("machineDependentFlags names flags the tree no longer has: %s", strings.Join(missing, ", "))
	}
	return b.String(), nil
}

// machinePlaceholders replaces in a default the values the machine decides:
// the home directory, the working directory, and a value read from an
// environment variable the flag's usage names.
func machinePlaceholders(f *pflag.Flag, def string) string {
	for _, m := range envInUsage.FindAllStringSubmatch(f.Usage, -1) {
		if v := os.Getenv(m[1]); v != "" && v == def {
			return "<env " + m[1] + ">"
		}
	}
	var pairs [][2]string
	if home, err := os.UserHomeDir(); err == nil && len(home) > 1 {
		pairs = append(pairs, [2]string{home, "<home>"})
	}
	if wd, err := os.Getwd(); err == nil && len(wd) > 1 {
		pairs = append(pairs, [2]string{wd, "<working directory>"})
	}
	sort.Slice(pairs, func(i, j int) bool { return len(pairs[i][0]) > len(pairs[j][0]) })
	for _, p := range pairs {
		def = strings.ReplaceAll(def, p[0], p[1])
	}
	return def
}

// ---------------------------------------------------------------------------
// The JSON output.
//
// A printed result is the argument of (*cli.Printer).Print, of a Print
// method of a local printer interface, of (*cli.BaseCommand).Output, or of
// (*json.Encoder).Encode on an encoder of os.Stdout (or of a writer
// parameter whose caller passes os.Stdout), in the non-test code of pkg/cli/commands/... . When
// that argument is an interface parameter of the enclosing function, that
// function prints too, and its callers' arguments are followed; when it is
// an interface variable, its assignments are. The packages are type-checked
// from source against the export data go list builds, under this binary's
// build tags.

type printedResult struct {
	pos  string
	typ  types.Type
	lit  *mapLiteral
	info *types.Info
	// proto is a proto message printed through its proto3 JSON mapping;
	// the proto file, not the Go struct tags, names its fields.
	proto bool
}

type mapLiteral struct {
	keys     []string
	types    []types.Type
	optional []bool // a key set only under a condition
	from     string // the function that returns the map, if not a literal
}

type jsonSurface struct {
	byFile     map[string]map[string]printedResult
	unresolved []string
	// marshalers maps a type of a scanned package whose MarshalJSON
	// returns json.Marshal(v) to the static type of v.
	marshalers map[string]types.Type
}

type checkedPackage struct {
	path  string
	files []*ast.File
	info  *types.Info
}

type callSite struct {
	pkg    *checkedPackage
	fn     *types.Func
	fnName string
	lit    *ast.FuncLit // the innermost function literal around the call
	call   *ast.CallExpr
	callee string // a declared function, by funcKey
	sig    string // a call of a function value, by funcValueKey
	sinkIf bool   // an interface Print method
}

var (
	jsonSurfaceOnce sync.Once
	jsonSurfaceVal  *jsonSurface
	jsonSurfaceErr  error
)

func loadJSONSurface(t *testing.T, tags []string) *jsonSurface {
	t.Helper()
	jsonSurfaceOnce.Do(func() {
		jsonSurfaceVal, jsonSurfaceErr = analyzeJSONSurface(tags)
	})
	if jsonSurfaceErr != nil {
		t.Fatal(jsonSurfaceErr)
	}
	return jsonSurfaceVal
}

type listedPackage struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	CgoFiles   []string
	Export     string
	DepOnly    bool
	Error      *struct{ Err string }
}

func analyzeJSONSurface(tags []string) (*jsonSurface, error) {
	root, err := surfaceRepoRoot()
	if err != nil {
		return nil, err
	}
	args := []string{"list", "-e", "-export", "-deps", "-json=ImportPath,Dir,GoFiles,CgoFiles,Export,DepOnly,Error"}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	if buildFlagSet("-race") {
		args = append(args, "-race")
	}
	args = append(args, "./pkg/cli/commands/...")
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	exports := map[string]string{}
	var targets []listedPackage
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p listedPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		if p.Error != nil && !p.DepOnly {
			return nil, fmt.Errorf("go list %s: %s", p.ImportPath, p.Error.Err)
		}
		exports[p.ImportPath] = p.Export
		if !p.DepOnly {
			targets = append(targets, p)
		}
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		f := exports[path]
		if f == "" {
			return nil, fmt.Errorf("go list built no export data for %s", path)
		}
		return os.Open(f)
	})
	var pkgs []*checkedPackage
	for _, p := range targets {
		cp := &checkedPackage{path: p.ImportPath}
		for _, name := range append(append([]string(nil), p.GoFiles...), p.CgoFiles...) {
			f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				return nil, err
			}
			cp.files = append(cp.files, f)
		}
		cp.info = &types.Info{
			Types: map[ast.Expr]types.TypeAndValue{},
			Defs:  map[*ast.Ident]types.Object{},
			Uses:  map[*ast.Ident]types.Object{},
		}
		var errs []string
		conf := types.Config{Importer: imp, FakeImportC: true, Error: func(err error) { errs = append(errs, err.Error()) }}
		_, _ = conf.Check(p.ImportPath, fset, cp.files, cp.info)
		if len(errs) > 0 {
			return nil, fmt.Errorf("type-check %s: %s", p.ImportPath, strings.Join(errs, "; "))
		}
		pkgs = append(pkgs, cp)
	}
	return collectPrints(fset, pkgs), nil
}

func funcKey(fn *types.Func) string {
	return fn.Origin().FullName()
}

// funcDisplay names a function without its package path.
func funcDisplay(fn *types.Func) string {
	sig, _ := fn.Type().(*types.Signature)
	if sig != nil && sig.Recv() != nil {
		return "(" + types.TypeString(sig.Recv().Type(), func(*types.Package) string { return "" }) + ")." + fn.Name()
	}
	return fn.Name()
}

// marshalerOf reads a MarshalJSON method declared in a scanned package. It
// returns the receiver type's name and, when the body is
// "return json.Marshal(v)", the static type of v; any other body gives a
// reason the JSON cannot be described. A declaration that is not a
// MarshalJSON method gives an empty name.
func marshalerOf(d *ast.FuncDecl, fn *types.Func, info *types.Info) (string, types.Type, string) {
	sig, _ := fn.Type().(*types.Signature)
	if d.Name.Name != "MarshalJSON" || sig == nil || sig.Recv() == nil {
		return "", nil, ""
	}
	recv := sig.Recv().Type()
	if p, ok := recv.(*types.Pointer); ok {
		recv = p.Elem()
	}
	n := namedOf(recv)
	if n == nil {
		return "", nil, ""
	}
	name := surfaceTypeString(n)
	if len(d.Body.List) != 1 {
		return name, nil, "the body is not return json.Marshal(v)"
	}
	ret, ok := d.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return name, nil, "the body is not return json.Marshal(v)"
	}
	call, ok := ast.Unparen(ret.Results[0]).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return name, nil, "the body is not return json.Marshal(v)"
	}
	m, ok := calledObject(call, info).(*types.Func)
	if !ok || m.Pkg() == nil || m.Pkg().Path() != "encoding/json" || m.Name() != "Marshal" {
		return name, nil, "the body is not return json.Marshal(v)"
	}
	t := info.TypeOf(call.Args[0])
	if t == nil {
		return name, nil, "the type of the marshalled value is unknown"
	}
	return name, t, ""
}

func collectPrints(fset *token.FileSet, pkgs []*checkedPackage) *jsonSurface {
	defs := map[*types.Var][]ast.Expr{}
	tuples := map[*types.Var]tupleDef{}
	sets := map[*types.Var][]mapSet{}
	funcs := map[string]funcSource{}
	marshalers := map[string]types.Type{}
	var badMarshalers []string
	var calls []callSite
	for _, p := range pkgs {
		info := p.info
		for _, f := range p.files {
			var stack []ast.Node
			ast.Inspect(f, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, n)
				switch n := n.(type) {
				case *ast.AssignStmt:
					recordMapSets(info, n, stack, sets)
					if len(n.Lhs) == len(n.Rhs) {
						for i, l := range n.Lhs {
							if id, ok := l.(*ast.Ident); ok {
								if v, ok := info.ObjectOf(id).(*types.Var); ok {
									defs[v] = append(defs[v], n.Rhs[i])
								}
							}
						}
					} else if len(n.Rhs) == 1 {
						if call, ok := ast.Unparen(n.Rhs[0]).(*ast.CallExpr); ok {
							for i, l := range n.Lhs {
								if id, ok := l.(*ast.Ident); ok {
									if v, ok := info.ObjectOf(id).(*types.Var); ok {
										tuples[v] = tupleDef{call: call, index: i}
									}
								}
							}
						}
					}
				case *ast.ValueSpec:
					if len(n.Names) == len(n.Values) {
						for i, id := range n.Names {
							if v, ok := info.Defs[id].(*types.Var); ok {
								defs[v] = append(defs[v], n.Values[i])
							}
						}
					}
				}
				return true
			})
			for _, decl := range f.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if fn, _ := info.Defs[d.Name].(*types.Func); fn != nil && d.Body != nil {
						funcs[funcKey(fn)] = funcSource{decl: d, info: info}
						if name, t, fail := marshalerOf(d, fn, info); fail != "" {
							badMarshalers = append(badMarshalers, fmt.Sprintf("%s (MarshalJSON of %s: %s)", relPosition(fset.Position(d.Pos())), name, fail))
						} else if t != nil {
							marshalers[name] = t
						}
						calls = walkCalls(p, fn, funcDisplay(fn), d.Body, calls)
					}
				case *ast.GenDecl:
					// The function literals of package-level variables.
					for _, spec := range d.Specs {
						if vs, ok := spec.(*ast.ValueSpec); ok {
							for i, v := range vs.Values {
								name := "var"
								if i < len(vs.Names) {
									name = "var " + vs.Names[i].Name
								}
								calls = walkCalls(p, nil, name, v, calls)
							}
						}
					}
				}
			}
		}
	}

	r := &printResolver{
		fset:       fset,
		defs:       defs,
		maps:       &mapSources{defs: defs, sets: sets, funcs: funcs},
		tuples:     tuples,
		sinks:      map[string]map[int]string{cliPrinterPrint: {0: ""}, cliBaseOutput: {0: ""}},
		results:    map[string]map[[2]int]string{},
		writers:    map[string]map[int][]writerUse{},
		writerSeen: map[string]bool{},
	}
	for changed := true; changed; {
		r.changed = false
		r.out = &jsonSurface{byFile: map[string]map[string]printedResult{}}
		r.litCount = map[string]int{}
		for _, c := range calls {
			idx := r.sinks[c.callee]
			if c.sig != "" {
				idx = r.sinks[c.sig]
			}
			if c.sinkIf {
				idx = map[int]string{0: ""}
			}
			if c.callee == jsonEncoderEncode && len(c.call.Args) == 1 {
				for _, w := range encoderWriters(c, defs) {
					r.writeTo(c, w, writerUse{site: c, arg: c.call.Args[0]})
				}
			}
			// A function that writes JSON to one of its parameters:
			// what it writes is printed where the caller passes os.Stdout.
			var writes []func()
			for wi, uses := range r.writers[c.callee] {
				if wi >= len(c.call.Args) {
					continue
				}
				for _, u := range uses {
					writes = append(writes, func() { r.writeTo(c, c.call.Args[wi], r.substitute(c, u)) })
				}
			}
			for _, w := range writes {
				w()
			}
			for i, kind := range idx {
				if i < len(c.call.Args) {
					r.resolve(c, c.call.Args[i], 0, kind)
				}
			}
			// A function argument whose results are printed: follow the
			// return statements of the literal passed.
			for pr, kind := range r.results[c.callee] {
				if pr[0] >= len(c.call.Args) {
					continue
				}
				lit, ok := ast.Unparen(c.call.Args[pr[0]]).(*ast.FuncLit)
				if !ok {
					r.out.unresolved = append(r.out.unresolved, fmt.Sprintf("%s (a function whose result %d is printed, in %s)", fset.Position(c.call.Args[pr[0]].Pos()), pr[1], c.fnName))
					continue
				}
				inner := c
				inner.lit = lit
				for _, ret := range returnsOf(lit) {
					if pr[1] < len(ret.Results) && len(ret.Results) > 1 {
						r.resolve(inner, ret.Results[pr[1]], 0, kind)
					}
				}
			}
		}
		changed = r.changed
	}
	a := r.out
	a.marshalers = marshalers
	a.unresolved = append(a.unresolved, badMarshalers...)
	sort.Strings(a.unresolved)
	a.unresolved = uniqueStrings(a.unresolved)
	return a
}

// walkCalls appends the calls under node, each with the function and the
// innermost function literal around it.
func walkCalls(p *checkedPackage, fn *types.Func, fnName string, node ast.Node, calls []callSite) []callSite {
	info := p.info
	var stack []ast.Node
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		site := callSite{pkg: p, fn: fn, fnName: fnName, lit: innermostLit(stack[:len(stack)-1]), call: call}
		var obj types.Object
		switch fun := ast.Unparen(call.Fun).(type) {
		case *ast.SelectorExpr:
			obj = info.Uses[fun.Sel]
		case *ast.Ident:
			obj = info.Uses[fun]
		}
		switch callee := obj.(type) {
		case *types.Func:
			site.callee = funcKey(callee)
			site.sinkIf = isInterfacePrint(callee)
		case *types.Var:
			site.sig = funcValueKey(p.path, callee.Type())
		default:
			return true
		}
		calls = append(calls, site)
		return true
	})
	return calls
}

type tupleDef struct {
	call  *ast.CallExpr
	index int
}

// printResolver follows a printed expression to the concrete types it can
// hold, marking the functions that forward it to a printer.
type printResolver struct {
	fset       *token.FileSet
	defs       map[*types.Var][]ast.Expr
	maps       *mapSources
	tuples     map[*types.Var]tupleDef
	sinks      map[string]map[int]string      // function (or function value) -> printed parameter -> kind
	results    map[string]map[[2]int]string   // function -> (function parameter, result) printed -> kind
	writers    map[string]map[int][]writerUse // function -> writer parameter -> the values written to it as JSON
	writerSeen map[string]bool
	changed    bool
	out        *jsonSurface
	litCount   map[string]int
}

func (r *printResolver) mark(key string, i int, kind string) {
	if r.sinks[key] == nil {
		r.sinks[key] = map[int]string{}
	}
	if _, ok := r.sinks[key][i]; !ok {
		r.sinks[key][i] = kind
		r.changed = true
	}
}

// resolve follows e to the concrete types it can hold. kind is "" for a
// value encoding/json prints and kindProto for a proto message printed
// through its proto3 JSON mapping.
func (r *printResolver) resolve(c callSite, e ast.Expr, depth int, kind string) {
	info := c.pkg.info
	t := info.TypeOf(e)
	if t == nil {
		r.out.unresolved = append(r.out.unresolved, relPosition(r.fset.Position(e.Pos())))
		return
	}
	if !types.IsInterface(t) {
		r.out.add(r.fset, c, e, t, r.maps, r.litCount, kind)
		return
	}
	if call, ok := ast.Unparen(e).(*ast.CallExpr); ok && depth < 8 {
		if arg := protoViewArg(call, info); arg != nil {
			r.resolve(c, arg, depth+1, kindProto)
			return
		}
	}
	if id, ok := ast.Unparen(e).(*ast.Ident); ok && depth < 8 {
		if v, ok := info.Uses[id].(*types.Var); ok {
			if c.lit != nil {
				if pi := litParamIndex(c.lit, info, v); pi >= 0 {
					r.mark(funcValueKey(c.pkg.path, info.TypeOf(c.lit)), pi, kind)
					return
				}
			}
			if pi := paramIndex(c.fn, v); c.fn != nil && pi >= 0 {
				r.mark(funcKey(c.fn), pi, kind)
				return
			}
			if xs := r.defs[v]; len(xs) > 0 {
				for _, x := range xs {
					r.resolve(c, x, depth+1, kind)
				}
				return
			}
			if td, ok := r.tuples[v]; ok {
				if arg := protoViewArg(td.call, info); arg != nil && td.index == 0 {
					r.resolve(c, arg, depth+1, kindProto)
					return
				}
				if fid, ok := ast.Unparen(td.call.Fun).(*ast.Ident); ok {
					if fv, ok := info.Uses[fid].(*types.Var); ok {
						if pi := paramIndex(c.fn, fv); c.fn != nil && pi >= 0 {
							key := funcKey(c.fn)
							if r.results[key] == nil {
								r.results[key] = map[[2]int]string{}
							}
							if _, ok := r.results[key][[2]int{pi, td.index}]; !ok {
								r.results[key][[2]int{pi, td.index}] = kind
								r.changed = true
							}
							return
						}
					}
				}
			}
		}
	}
	r.out.unresolved = append(r.out.unresolved, fmt.Sprintf("%s (%s in %s)", relPosition(r.fset.Position(e.Pos())), types.ExprString(e), c.fnName))
}

const kindProto = "proto"

// protoViewArg returns the message of a call of a function that takes one
// proto message and returns the generic value of its proto3 JSON mapping.
func protoViewArg(call *ast.CallExpr, info *types.Info) ast.Expr {
	if len(call.Args) != 1 {
		return nil
	}
	var obj types.Object
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		obj = info.Uses[fun.Sel]
	case *ast.Ident:
		obj = info.Uses[fun]
	}
	fn, ok := obj.(*types.Func)
	if !ok {
		return nil
	}
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil || sig.Params().Len() != 1 || sig.Results().Len() == 0 || !types.IsInterface(sig.Results().At(0).Type()) {
		return nil
	}
	// proto.Message is an alias of protoreflect.ProtoMessage.
	n, ok := types.Unalias(sig.Params().At(0).Type()).(*types.Named)
	if !ok || n.Obj().Pkg() == nil || n.Obj().Pkg().Path() != "google.golang.org/protobuf/reflect/protoreflect" || n.Obj().Name() != "ProtoMessage" {
		return nil
	}
	return call.Args[0]
}

// funcValueKey names the calls of function values of one signature in one
// package: a function literal that prints one of its parameters makes
// every call of a value of its signature in its package a print.
func funcValueKey(pkg string, t types.Type) string {
	sig, ok := t.Underlying().(*types.Signature)
	if !ok {
		return "value " + pkg + " " + types.TypeString(t.Underlying(), nil)
	}
	list := func(tu *types.Tuple) string {
		parts := make([]string, tu.Len())
		for i := range parts {
			parts[i] = types.TypeString(tu.At(i).Type(), nil)
		}
		return strings.Join(parts, ", ")
	}
	return "value " + pkg + " func(" + list(sig.Params()) + ") (" + list(sig.Results()) + ")"
}

func innermostLit(stack []ast.Node) *ast.FuncLit {
	for i := len(stack) - 1; i >= 0; i-- {
		if lit, ok := stack[i].(*ast.FuncLit); ok {
			return lit
		}
	}
	return nil
}

func litParamIndex(lit *ast.FuncLit, info *types.Info, v *types.Var) int {
	i := 0
	for _, field := range lit.Type.Params.List {
		if len(field.Names) == 0 {
			i++
			continue
		}
		for _, name := range field.Names {
			if info.Defs[name] == v {
				return i
			}
			i++
		}
	}
	return -1
}

// returnsOf lists the return statements of a function literal, not of the
// literals inside it.
func returnsOf(lit *ast.FuncLit) []*ast.ReturnStmt {
	var out []*ast.ReturnStmt
	ast.Inspect(lit.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			out = append(out, n)
		}
		return true
	})
	return out
}

// isInterfacePrint reports a Print(v any) error method of an interface
// type: a printer the command reaches through an interface of its own.
func isInterfacePrint(fn *types.Func) bool {
	if fn.Name() != "Print" {
		return false
	}
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil || sig.Recv() == nil || !types.IsInterface(sig.Recv().Type()) {
		return false
	}
	return sig.Params().Len() == 1 && types.IsInterface(sig.Params().At(0).Type())
}

// encoderWriters returns the writers the encoder of an Encode call was
// made for by json.NewEncoder, directly or through a variable.
func encoderWriters(c callSite, defs map[*types.Var][]ast.Expr) []ast.Expr {
	sel, ok := ast.Unparen(c.call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	info := c.pkg.info
	var out []ast.Expr
	var walk func(e ast.Expr, depth int)
	walk = func(e ast.Expr, depth int) {
		switch e := ast.Unparen(e).(type) {
		case *ast.CallExpr:
			var obj types.Object
			if s, ok := ast.Unparen(e.Fun).(*ast.SelectorExpr); ok {
				obj = info.Uses[s.Sel]
			}
			if fn, ok := obj.(*types.Func); ok && funcKey(fn) == jsonNewEncoder && len(e.Args) == 1 {
				out = append(out, e.Args[0])
			}
		case *ast.Ident:
			if v, ok := info.Uses[e].(*types.Var); ok && depth < 8 {
				for _, x := range defs[v] {
					walk(x, depth+1)
				}
			}
		}
	}
	walk(sel.X, 0)
	return out
}

// isOsStdout reports whether e is os.Stdout, directly or through a
// variable assigned it.
func isOsStdout(info *types.Info, defs map[*types.Var][]ast.Expr, e ast.Expr, depth int) bool {
	switch e := ast.Unparen(e).(type) {
	case *ast.SelectorExpr:
		v, ok := info.Uses[e.Sel].(*types.Var)
		return ok && v.Pkg() != nil && v.Pkg().Path() == "os" && v.Name() == "Stdout"
	case *ast.Ident:
		if v, ok := info.Uses[e].(*types.Var); ok && depth < 8 {
			for _, x := range defs[v] {
				if isOsStdout(info, defs, x, depth+1) {
					return true
				}
			}
		}
	}
	return false
}

// writerUse is a value written as JSON to a writer: arg, evaluated in the
// function of site.
type writerUse struct {
	site callSite
	arg  ast.Expr
}

// writeTo records that use is written to the writer w, an argument of the
// call c: printed when w is os.Stdout, and written to the writer
// parameter of c's function when w is one, which its callers decide.
func (r *printResolver) writeTo(c callSite, w ast.Expr, use writerUse) {
	info := c.pkg.info
	if isOsStdout(info, r.defs, w, 0) {
		r.resolve(use.site, use.arg, 0, "")
		return
	}
	id, ok := ast.Unparen(w).(*ast.Ident)
	if !ok || c.fn == nil {
		return
	}
	v, ok := info.Uses[id].(*types.Var)
	if !ok || (c.lit != nil && litParamIndex(c.lit, info, v) >= 0) {
		return
	}
	wi := paramIndex(c.fn, v)
	if wi < 0 {
		return
	}
	key := funcKey(c.fn)
	seen := fmt.Sprintf("%s %d %d", key, wi, use.arg.Pos())
	if r.writerSeen[seen] {
		return
	}
	r.writerSeen[seen] = true
	if r.writers[key] == nil {
		r.writers[key] = map[int][]writerUse{}
	}
	r.writers[key][wi] = append(r.writers[key][wi], use)
	r.changed = true
}

// substitute rewrites a use recorded in a callee for the call c: a value
// that is a parameter of the callee is c's argument for it.
func (r *printResolver) substitute(c callSite, u writerUse) writerUse {
	id, ok := ast.Unparen(u.arg).(*ast.Ident)
	if !ok {
		return u
	}
	info := u.site.pkg.info
	v, ok := info.Uses[id].(*types.Var)
	if !ok || (u.site.lit != nil && litParamIndex(u.site.lit, info, v) >= 0) {
		return u
	}
	if vi := paramIndex(u.site.fn, v); vi >= 0 && vi < len(c.call.Args) {
		return writerUse{site: c, arg: c.call.Args[vi]}
	}
	return u
}

func paramIndex(fn *types.Func, v *types.Var) int {
	if fn == nil {
		return -1
	}
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil {
		return -1
	}
	for i := 0; i < sig.Params().Len(); i++ {
		if sig.Params().At(i) == v {
			return i
		}
	}
	return -1
}

func (a *jsonSurface) add(fset *token.FileSet, c callSite, e ast.Expr, t types.Type, maps *mapSources, litCount map[string]int, kind string) {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if n, ok := types.Unalias(t).(*types.Named); ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path()+"."+n.Obj().Name() == cliTableData {
		return // table output is for people
	}
	file := jsonGoldenFile(c.pkg.path)
	if a.byFile[file] == nil {
		a.byFile[file] = map[string]printedResult{}
	}
	r := printedResult{pos: relPosition(fset.Position(e.Pos())), typ: t, info: c.pkg.info}
	name := surfaceTypeString(t)
	if kind == kindProto {
		name = "proto3 JSON of " + name
		r.proto = true
	} else if lit, fail := mapLiteralOf(e, c.pkg.info, maps); lit != nil {
		key := c.pkg.path + " " + c.fnName
		name = "map literal in " + c.fnName
		if lit.from != "" {
			key += " " + lit.from
			name = "map from " + lit.from + " in " + c.fnName
		}
		litCount[key]++
		if n := litCount[key]; n > 1 {
			name += " #" + strconv.Itoa(n)
		}
		r.lit = lit
	} else if fail != "" {
		a.unresolved = append(a.unresolved, fmt.Sprintf("%s (%s in %s: %s)", r.pos, types.ExprString(e), c.fnName, fail))
		return
	}
	if _, ok := a.byFile[file][name]; !ok {
		a.byFile[file][name] = r
	}
}

// mapLiteralOf returns the keys of a printed map with constant string
// keys (see mapSources.mapOf), or why a map it follows has other keys.
func mapLiteralOf(e ast.Expr, info *types.Info, m *mapSources) (*mapLiteral, string) {
	return m.mapOf(e, info, 0)
}

// mapSet is an assignment m[key] = value to a map variable.
type mapSet struct {
	key      string
	dynamic  bool // the key is not a constant
	typ      types.Type
	optional bool // under an if, switch or loop the map's declaration is not in
}

// funcSource is the declaration of a function of a scanned package.
type funcSource struct {
	decl *ast.FuncDecl
	info *types.Info
}

// mapSources is what mapLiteralOf follows: the assignments of variables,
// the constant-key assignments to map variables, and the declared
// functions of the scanned packages.
type mapSources struct {
	defs  map[*types.Var][]ast.Expr
	sets  map[*types.Var][]mapSet
	funcs map[string]funcSource
}

// recordMapSets records the assignments to an element of a map variable.
func recordMapSets(info *types.Info, n *ast.AssignStmt, stack []ast.Node, sets map[*types.Var][]mapSet) {
	if n.Tok != token.ASSIGN || len(n.Lhs) != len(n.Rhs) {
		return
	}
	for i, l := range n.Lhs {
		ix, ok := ast.Unparen(l).(*ast.IndexExpr)
		if !ok {
			continue
		}
		id, ok := ast.Unparen(ix.X).(*ast.Ident)
		if !ok {
			continue
		}
		v, ok := info.Uses[id].(*types.Var)
		if !ok {
			continue
		}
		if _, ok := v.Type().Underlying().(*types.Map); !ok {
			continue
		}
		set := mapSet{typ: info.TypeOf(n.Rhs[i])}
		if tv := info.Types[ix.Index]; tv.Value != nil && tv.Value.Kind() == constant.String {
			set.key = constant.StringVal(tv.Value)
		} else {
			set.dynamic = true
		}
		for _, s := range stack {
			switch s.(type) {
			case *ast.IfStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt, *ast.ForStmt, *ast.RangeStmt:
				if s.Pos() > v.Pos() {
					set.optional = true
				}
			}
		}
		sets[v] = append(sets[v], set)
	}
}

// mapOf returns the keys of a map with string keys that e evaluates to: a
// composite literal, a variable assigned once a literal, a make or a call,
// with the constant-key assignments to it, or the result of a function of
// a scanned package. It returns a reason when it follows a map whose keys
// it cannot name, and neither when e is no map it follows.
func (m *mapSources) mapOf(e ast.Expr, info *types.Info, depth int) (*mapLiteral, string) {
	if depth > 8 {
		return nil, "nested too deep"
	}
	e = ast.Unparen(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = ast.Unparen(u.X)
	}
	if t := info.TypeOf(e); t == nil || !stringKeyedMap(t) {
		return nil, ""
	}
	switch x := e.(type) {
	case *ast.CompositeLit:
		return compositeKeys(x, info), ""
	case *ast.Ident:
		v, ok := info.Uses[x].(*types.Var)
		if !ok || len(m.defs[v]) != 1 {
			return nil, ""
		}
		var lit *mapLiteral
		var fail string
		switch d := ast.Unparen(m.defs[v][0]).(type) {
		case *ast.CompositeLit:
			lit = compositeKeys(d, info)
		case *ast.CallExpr:
			if b, ok := calledObject(d, info).(*types.Builtin); ok && b.Name() == "make" {
				lit = &mapLiteral{}
			} else {
				lit, fail = m.mapOf(d, info, depth+1)
			}
		}
		if lit == nil {
			return nil, fail
		}
		return m.withSets(lit, v)
	case *ast.CallExpr:
		fn, ok := calledObject(x, info).(*types.Func)
		if !ok {
			return nil, ""
		}
		src, ok := m.funcs[funcKey(fn)]
		if !ok {
			return nil, ""
		}
		if sig, _ := fn.Type().(*types.Signature); sig == nil || sig.Results().Len() != 1 {
			return nil, ""
		}
		lit, fail := m.returned(src, depth+1)
		if lit == nil {
			return nil, "the map " + funcDisplay(fn) + " returns: " + fail
		}
		lit.from = funcDisplay(fn)
		return lit, ""
	}
	return nil, ""
}

// withSets adds to lit the keys assigned to the map variable v.
func (m *mapSources) withSets(lit *mapLiteral, v *types.Var) (*mapLiteral, string) {
	for _, s := range m.sets[v] {
		if s.dynamic {
			return nil, "an element of " + v.Name() + " is set with a key that is not a constant"
		}
		if i := slices.Index(lit.keys, s.key); i >= 0 {
			lit.optional[i] = lit.optional[i] && s.optional
			continue
		}
		lit.keys = append(lit.keys, s.key)
		lit.types = append(lit.types, s.typ)
		lit.optional = append(lit.optional, s.optional)
	}
	return lit, ""
}

// returned merges the maps the return statements of src return: a key
// is optional unless every return sets it unconditionally.
func (m *mapSources) returned(src funcSource, depth int) (*mapLiteral, string) {
	var rets []*ast.ReturnStmt
	ast.Inspect(src.decl.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			rets = append(rets, n)
		}
		return true
	})
	var lits []*mapLiteral
	for _, ret := range rets {
		if len(ret.Results) != 1 {
			return nil, "a return without its value"
		}
		if id, ok := ast.Unparen(ret.Results[0]).(*ast.Ident); ok {
			if _, ok := src.info.Uses[id].(*types.Nil); ok {
				continue
			}
		}
		lit, fail := m.mapOf(ret.Results[0], src.info, depth)
		if lit == nil {
			if fail == "" {
				fail = "a returned map that is no literal, make or local variable assigned once"
			}
			return nil, fail
		}
		lits = append(lits, lit)
	}
	if len(lits) == 0 {
		return nil, "no returned map"
	}
	out := &mapLiteral{}
	for _, lit := range lits {
		for i, k := range lit.keys {
			if j := slices.Index(out.keys, k); j >= 0 {
				out.optional[j] = out.optional[j] || lit.optional[i]
				continue
			}
			out.keys = append(out.keys, k)
			out.types = append(out.types, lit.types[i])
			out.optional = append(out.optional, lit.optional[i])
		}
	}
	for j, k := range out.keys {
		for _, lit := range lits {
			if !slices.Contains(lit.keys, k) {
				out.optional[j] = true
			}
		}
	}
	return out, ""
}

func stringKeyedMap(t types.Type) bool {
	mt, ok := t.Underlying().(*types.Map)
	if !ok {
		return false
	}
	b, ok := mt.Key().Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

// compositeKeys returns the keys of a map composite literal, or nil when
// a key is not a constant string.
func compositeKeys(cl *ast.CompositeLit, info *types.Info) *mapLiteral {
	lit := &mapLiteral{}
	for _, el := range cl.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			return nil
		}
		tv := info.Types[kv.Key]
		if tv.Value == nil || tv.Value.Kind() != constant.String {
			return nil
		}
		lit.keys = append(lit.keys, constant.StringVal(tv.Value))
		lit.types = append(lit.types, info.TypeOf(kv.Value))
		lit.optional = append(lit.optional, false)
	}
	return lit
}

// calledObject is the function or builtin a call names.
func calledObject(call *ast.CallExpr, info *types.Info) types.Object {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		return info.Uses[fun.Sel]
	case *ast.Ident:
		return info.Uses[fun]
	}
	return nil
}

func relPosition(p token.Position) string {
	if root, err := surfaceRepoRoot(); err == nil {
		if rel, err := filepath.Rel(root, p.Filename); err == nil {
			return fmt.Sprintf("%s:%d", filepath.ToSlash(rel), p.Line)
		}
	}
	return p.String()
}

// jsonGoldenFile names the golden file of the package that prints.
func jsonGoldenFile(pkgPath string) string {
	rel := strings.TrimPrefix(strings.TrimPrefix(pkgPath, surfaceCLIPackage), "/")
	if rel == "" {
		return "commands.golden"
	}
	return strings.ReplaceAll(rel, "/", "-") + ".golden"
}

func surfaceQualifier(p *types.Package) string {
	return strings.TrimPrefix(p.Path(), surfaceModulePath+"/")
}

func surfaceTypeString(t types.Type) string {
	return types.TypeString(t, surfaceQualifier)
}

// jsonShaper describes the JSON encoding/json writes for a Go type: named
// struct types by name, each expanded once in the file's type section.
type jsonShaper struct {
	marshalers map[string]types.Type // see jsonSurface.marshalers
	marshaling map[string]bool       // the marshalers being shaped
	structs    map[string]*types.Struct
	queue      []string
	inline     map[*types.Named]bool
}

func (s *jsonShaper) shape(t types.Type) string {
	t = types.Unalias(t)
	if n := namedOf(t); n != nil {
		name := surfaceTypeString(n)
		if n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "time" && n.Obj().Name() == "Time" {
			return "string(time)"
		}
		if hasMethod(n, "MarshalJSON") {
			if mt, ok := s.marshalers[name]; ok && !s.marshaling[name] {
				s.marshaling[name] = true
				defer delete(s.marshaling, name)
				return s.shape(mt)
			}
			return "json(" + name + ")"
		}
		if hasMethod(n, "MarshalText") {
			return "string(" + name + ")"
		}
	}
	switch u := t.(type) {
	case *types.Pointer:
		return s.shape(u.Elem())
	case *types.Named:
		if st, ok := u.Underlying().(*types.Struct); ok {
			name := surfaceTypeString(u)
			if _, ok := s.structs[name]; !ok {
				s.structs[name] = st
				s.queue = append(s.queue, name)
			}
			return name
		}
		if s.inline[u] {
			return surfaceTypeString(u)
		}
		s.inline[u] = true
		defer delete(s.inline, u)
		return s.shape(u.Underlying())
	case *types.Basic:
		switch {
		case u.Info()&types.IsBoolean != 0:
			return "bool"
		case u.Info()&(types.IsInteger|types.IsFloat) != 0:
			return "number"
		case u.Info()&types.IsString != 0:
			return "string"
		case u.Kind() == types.UntypedNil:
			return "null"
		}
		return u.Name()
	case *types.Slice:
		if b, ok := u.Elem().Underlying().(*types.Basic); ok && b.Kind() == types.Byte && namedOf(u.Elem()) == nil {
			return "string(base64)"
		}
		return "array of " + s.shape(u.Elem())
	case *types.Array:
		return "array of " + s.shape(u.Elem())
	case *types.Map:
		return "object of " + s.shape(u.Elem())
	case *types.Interface, *types.TypeParam:
		return "any"
	case *types.Struct:
		return "{" + strings.Join(s.fields(u, 0), ", ") + "}"
	}
	return "unsupported(" + surfaceTypeString(t) + ")"
}

// fields lists the JSON members of a struct in encoding order: exported
// fields by their json tag name, embedded structs without a tag inlined.
// A name seen twice keeps its first, shallowest, occurrence.
func (s *jsonShaper) fields(st *types.Struct, depth int) []string {
	var out []string
	seen := map[string]bool{}
	add := func(name, line string) {
		if !seen[name] {
			seen[name] = true
			out = append(out, line)
		}
	}
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		tag := reflect.StructTag(st.Tag(i)).Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if f.Embedded() && name == "" {
			ft := types.Unalias(f.Type())
			if p, ok := ft.(*types.Pointer); ok {
				ft = types.Unalias(p.Elem())
			}
			if inner, ok := ft.Underlying().(*types.Struct); ok && depth < 8 && !marshals(ft) {
				for _, l := range s.fields(inner, depth+1) {
					n, _, _ := strings.Cut(l, " ")
					add(n, l)
				}
				continue
			}
			if !f.Exported() {
				continue
			}
		}
		if !f.Exported() {
			continue
		}
		if name == "" {
			name = f.Name()
		}
		line := name + " " + s.shape(f.Type())
		for _, o := range strings.Split(opts, ",") {
			switch o {
			case "omitempty", "omitzero", "string":
				line += " " + o
			}
		}
		add(name, line)
	}
	return out
}

func marshals(t types.Type) bool {
	n := namedOf(t)
	return n != nil && (hasMethod(n, "MarshalJSON") || hasMethod(n, "MarshalText"))
}

func namedOf(t types.Type) *types.Named {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	n, _ := t.(*types.Named)
	return n
}

func hasMethod(n *types.Named, name string) bool {
	ms := types.NewMethodSet(types.NewPointer(n))
	for i := 0; i < ms.Len(); i++ {
		if ms.At(i).Obj().Name() == name {
			return true
		}
	}
	return false
}

// render writes the golden file of one printing package: the listed
// results, then the shape of each, then each named struct they reach.
func (a *jsonSurface) render(file string, listed []string, tags []string) string {
	var b strings.Builder
	b.WriteString(goldenHeader("cli-json-golden", "The JSON field names and types of each result platformctl prints with --output json from package "+goldenFilePackage(file)+".", tags))
	b.WriteString("\n")
	for _, name := range listed {
		b.WriteString("print " + name + "\n")
	}
	b.WriteString("\n")
	s := &jsonShaper{marshalers: a.marshalers, marshaling: map[string]bool{}, structs: map[string]*types.Struct{}, inline: map[*types.Named]bool{}}
	printed := a.byFile[file]
	for _, name := range listed {
		r, ok := printed[name]
		if !ok {
			continue
		}
		if r.proto {
			b.WriteString("result " + name + ": proto3 JSON\n")
			continue
		}
		if r.lit != nil {
			parts := make([]string, len(r.lit.keys))
			for i, k := range r.lit.keys {
				parts[i] = k + " " + s.shape(r.lit.types[i])
				if r.lit.optional[i] {
					parts[i] += " optional"
				}
			}
			b.WriteString("result " + name + ": {" + strings.Join(parts, ", ") + "}\n")
			continue
		}
		b.WriteString("result " + name + ": " + s.shape(r.typ) + "\n")
	}
	for len(s.queue) > 0 {
		name := s.queue[0]
		s.queue = s.queue[1:]
		s.fields(s.structs[name], 0) // reach the types it names
	}
	for _, name := range sortedKeys(s.structs) {
		b.WriteString("\ntype " + name + "\n")
		for _, l := range s.fields(s.structs[name], 0) {
			b.WriteString("  " + l + "\n")
		}
	}
	return b.String()
}

func goldenFilePackage(file string) string {
	rel := strings.TrimSuffix(file, ".golden")
	if rel == "commands" {
		return "pkg/cli/commands"
	}
	return "pkg/cli/commands/" + strings.ReplaceAll(rel, "-", "/")
}

// shapeSection is a golden file without its header and print list.
func shapeSection(text string) string {
	var keep []string
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "#") || strings.HasPrefix(l, "print ") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.TrimSpace(strings.Join(keep, "\n"))
}

type jsonGolden struct {
	text   string
	prints []string
}

func readJSONGoldens(t *testing.T) map[string]jsonGolden {
	t.Helper()
	entries, err := os.ReadDir(jsonGoldenDir)
	if err != nil {
		t.Fatalf("read %s: %v; %s", jsonGoldenDir, err, surfaceRewriteUsage)
	}
	out := map[string]jsonGolden{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".golden") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(jsonGoldenDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		g := jsonGolden{text: string(data)}
		for _, l := range strings.Split(g.text, "\n") {
			if p, ok := strings.CutPrefix(l, "print "); ok {
				g.prints = append(g.prints, p)
			}
		}
		out[e.Name()] = g
	}
	return out
}

var jsonGoldenWrite sync.Once

// writeJSONGoldens rewrites testdata/output/ from the code: one file per
// printing package, and none for a package that prints nothing.
func writeJSONGoldens(t *testing.T, a *jsonSurface, tags []string) {
	t.Helper()
	var err error
	jsonGoldenWrite.Do(func() {
		if err = os.MkdirAll(jsonGoldenDir, 0o755); err != nil {
			return
		}
		entries, rerr := os.ReadDir(jsonGoldenDir)
		if rerr != nil {
			err = rerr
			return
		}
		for _, e := range entries {
			if _, ok := a.byFile[e.Name()]; !ok && strings.HasSuffix(e.Name(), ".golden") {
				if err = os.Remove(filepath.Join(jsonGoldenDir, e.Name())); err != nil {
					return
				}
			}
		}
		for file, printed := range a.byFile {
			text := a.render(file, sortedKeys(printed), tags)
			if err = os.WriteFile(filepath.Join(jsonGoldenDir, file), []byte(text), 0o644); err != nil {
				return
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func uniqueStrings(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// fixtureFakes are stand-ins for the standard library and pkg/cli, enough
// for the analyzer to recognise os.Stdout, encoding/json and the printers.
var fixtureFakes = []fixtureSource{
	{"io", `package io
type Writer interface{ Write(p []byte) (int, error) }`},
	{"os", `package os
type File struct{}
func (*File) Write(p []byte) (int, error) { return len(p), nil }
var Stdout, Stderr = &File{}, &File{}`},
	{"encoding/json", `package json
import "io"
type Encoder struct{ w io.Writer }
func NewEncoder(w io.Writer) *Encoder { return &Encoder{w: w} }
func (*Encoder) SetIndent(prefix, indent string) {}
func (*Encoder) Encode(v any) error { return nil }
func Marshal(v any) ([]byte, error) { return nil, nil }`},
	{surfaceModulePath + "/pkg/cli", `package cli
type Printer struct{}
func (*Printer) Print(v any) error { return nil }
type BaseCommand struct{ printer *Printer }
func (b *BaseCommand) Output(v any) error { return b.printer.Print(v) }`},
}

type fixtureSource struct {
	path, src string
}

// fixtureSurface type-checks the fake packages, then the command packages
// given (paths below pkg/cli/commands), and runs collectPrints on the
// command packages alone, as analyzeJSONSurface does.
func fixtureSurface(t *testing.T, cmds ...fixtureSource) *jsonSurface {
	t.Helper()
	fset := token.NewFileSet()
	checked := map[string]*types.Package{}
	imp := importerFunc(func(path string) (*types.Package, error) {
		if p, ok := checked[path]; ok {
			return p, nil
		}
		return nil, fmt.Errorf("fixture has no package %s", path)
	})
	var out []*checkedPackage
	check := func(s fixtureSource) *checkedPackage {
		f, err := parser.ParseFile(fset, s.path+"/fixture.go", s.src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		cp := &checkedPackage{path: s.path, files: []*ast.File{f}, info: &types.Info{
			Types: map[ast.Expr]types.TypeAndValue{},
			Defs:  map[*ast.Ident]types.Object{},
			Uses:  map[*ast.Ident]types.Object{},
		}}
		conf := types.Config{Importer: imp}
		p, err := conf.Check(s.path, fset, cp.files, cp.info)
		if err != nil {
			t.Fatalf("type-check fixture %s: %v", s.path, err)
		}
		checked[s.path] = p
		return cp
	}
	for _, s := range fixtureFakes {
		check(s)
	}
	for _, s := range cmds {
		s.path = surfaceCLIPackage + "/" + s.path
		out = append(out, check(s))
	}
	return collectPrints(fset, out)
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

// fixtureRender renders the golden of fixture package pkg with every
// printed result listed, without the header.
func fixtureRender(a *jsonSurface, pkg string) string {
	file := pkg + ".golden"
	return shapeSection(a.render(file, sortedKeys(a.byFile[file]), nil))
}

// TestCollectPrints_BaseCommandOutput: a value passed to
// (*cli.BaseCommand).Output is printed.
func TestCollectPrints_BaseCommandOutput(t *testing.T) {
	a := fixtureSurface(t, fixtureSource{"fx", `package fx
import "` + surfaceModulePath + `/pkg/cli"
type result struct {
	Name string ` + "`json:\"name\"`" + `
}
func run(b *cli.BaseCommand) error { return b.Output(result{}) }`})
	if len(a.unresolved) > 0 {
		t.Fatalf("unresolved: %v", a.unresolved)
	}
	got := fixtureRender(a, "fx")
	want := "result pkg/cli/commands/fx.result: pkg/cli/commands/fx.result"
	if !strings.Contains(got, want) || !strings.Contains(got, "name string") {
		t.Fatalf("the value given to BaseCommand.Output is not listed:\n%s", got)
	}
}

// TestCollectPrints_WriterParameter: JSON written to a writer parameter is
// printed where a caller passes os.Stdout, and only there.
func TestCollectPrints_WriterParameter(t *testing.T) {
	a := fixtureSurface(t, fixtureSource{"fx", `package fx
import (
	"encoding/json"
	"io"
	"os"
)
type shown struct{ A string ` + "`json:\"a\"`" + ` }
type hidden struct{ B string ` + "`json:\"b\"`" + ` }
type deep struct{ C string ` + "`json:\"c\"`" + ` }
type direct struct{ D string ` + "`json:\"d\"`" + ` }
func encodeJSON(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
func writeDirect(w io.Writer) error { return json.NewEncoder(w).Encode(direct{}) }
func through(w io.Writer, v any) error { return encodeJSON(w, v) }
func show() error { return encodeJSON(os.Stdout, shown{}) }
func log() error { return encodeJSON(os.Stderr, hidden{}) }
func showDeep() error {
	out := os.Stdout
	return through(out, deep{})
}
func showDirect() error { return writeDirect(os.Stdout) }`})
	if len(a.unresolved) > 0 {
		t.Fatalf("unresolved: %v", a.unresolved)
	}
	got := sortedKeys(a.byFile["fx.golden"])
	want := []string{"pkg/cli/commands/fx.deep", "pkg/cli/commands/fx.direct", "pkg/cli/commands/fx.shown"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("printed results through a writer parameter:\ngot  %q\nwant %q", got, want)
	}
}

// TestShape_ReturnedMap: a printed map built by a function is followed into
// it; keys set under an if are optional, and a map with a key that is not a
// constant is reported as unresolved.
func TestShape_ReturnedMap(t *testing.T) {
	a := fixtureSurface(t, fixtureSource{"fx", `package fx
import "` + surfaceModulePath + `/pkg/cli"
type detail struct {
	ID   int
	Cert string
	Tags []string
}
func buildOutput(d *detail) map[string]interface{} {
	output := map[string]interface{}{
		"id": d.ID,
	}
	if d.Cert != "" {
		output["cert"] = d.Cert
	}
	output["tags"] = d.Tags
	return output
}
func buildDynamic(d *detail) map[string]interface{} {
	output := map[string]interface{}{"id": d.ID}
	for _, tag := range d.Tags {
		output[tag] = true
	}
	return output
}
func runGet(b *cli.BaseCommand, d *detail) error {
	output := buildOutput(d)
	return b.Output(output)
}
func runDynamic(b *cli.BaseCommand, d *detail) error { return b.Output(buildDynamic(d)) }`})
	got := fixtureRender(a, "fx")
	want := "result map from buildOutput in runGet: {id number, cert string optional, tags array of string}"
	if !strings.Contains(got, want) {
		t.Fatalf("the map buildOutput returns is not followed; want %q in:\n%s", want, got)
	}
	if strings.Contains(got, "runDynamic") {
		t.Fatalf("a map with a dynamic key is listed:\n%s", got)
	}
	if len(a.unresolved) != 1 || !strings.Contains(a.unresolved[0], "buildDynamic") {
		t.Fatalf("unresolved = %q, want the map buildDynamic returns", a.unresolved)
	}
}

// TestShape_Marshaler: a MarshalJSON of a scanned package that returns
// json.Marshal(v) is shaped as the static type of v; any other MarshalJSON
// there is reported as unresolved.
func TestShape_Marshaler(t *testing.T) {
	a := fixtureSurface(t, fixtureSource{"fx", `package fx
import (
	"encoding/json"
	"` + surfaceModulePath + `/pkg/cli"
)
type document struct {
	State string ` + "`json:\"state\"`" + `
}
type Result struct{ state string }
func (r *Result) document() document { return document{State: r.state} }
func (r *Result) MarshalJSON() ([]byte, error) { return json.Marshal(r.document()) }
type seconds int64
func (s seconds) text() string { return "" }
func (s seconds) MarshalJSON() ([]byte, error) { return json.Marshal(s.text()) }
type opaque struct{}
func (opaque) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(1)
	return b, err
}
type item struct {
	At    seconds ` + "`json:\"at\"`" + `
	Other opaque  ` + "`json:\"other\"`" + `
}
func runStatus(b *cli.BaseCommand) error { return b.Output(&Result{}) }
func runItem(b *cli.BaseCommand) error { return b.Output(item{}) }`})
	got := fixtureRender(a, "fx")
	for _, want := range []string{
		"result pkg/cli/commands/fx.Result: pkg/cli/commands/fx.document",
		"  state string",
		"  at string",
	} {
		if !strings.Contains(got, want+"\n") {
			t.Fatalf("want %q in:\n%s", want, got)
		}
	}
	if len(a.unresolved) != 1 || !strings.Contains(a.unresolved[0], "MarshalJSON of pkg/cli/commands/fx.opaque") {
		t.Fatalf("unresolved = %q, want the MarshalJSON of opaque", a.unresolved)
	}
}
