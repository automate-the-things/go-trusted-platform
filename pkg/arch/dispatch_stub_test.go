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

// Dispatch-stub check (#317): every operation a transport serves must reach
// a real implementation.
//
// The check is static: it parses the source of the served build (the tag set
// this test binary was built with) and resolves each operation through the
// QUIC opcode dispatch, the registered gRPC services, the REST routes and the
// MCP tool switch to the definition that handles it. Static analysis was
// chosen over runtime introspection because the stubs are a property of the
// code, not of a running daemon: a runtime probe needs a fully wired daemon
// (TPM, storage, SDK) for every transport and still cannot tell a stub from a
// handler that refused a bad request, while the source shows the returned
// value directly and points at its file:line.
//
// Every stub still served on main is listed in stubExceptions. The table may
// only shrink; see docs/daemon/engineering.md "Dispatch-stub check".
package arch_test

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// stubException is one served stub the check tolerates until it is
// implemented: the operation as the check names it, the stub's file:line,
// and why it is still a stub.
type stubException struct {
	Operation string
	At        string
	Reason    string
}

// stubExceptions lists every stub served on main. It may only shrink: when a
// stub is implemented, the check reports its entry stale; delete the entry
// and lower stubExceptionCeiling to the new length. Never add an entry for a
// new stub — implement the operation instead.
var stubExceptions = []stubException{
	{"gRPC PlatformIAMService/CreateToken", "pkg/api/daemon/iam_grpc_service.go:1141", "token issuance runs through go-quicbaas OIDC flows; RPC answers Unimplemented"},
	{"gRPC PlatformIAMService/RevokeToken", "pkg/api/daemon/iam_grpc_service.go:1148", "token revocation runs through go-quicbaas OIDC flows; RPC answers Unimplemented"},
	{"QUIC quicwire.OpIAMTokenCreate", "pkg/api/daemon/quic_iam.go:137", "QUIC parity with the OIDC-only gRPC CreateToken"},
	{"QUIC quicwire.OpIAMTokenRevoke", "pkg/api/daemon/quic_iam.go:139", "QUIC parity with the OIDC-only gRPC RevokeToken"},
}

// stubExceptionCeiling is len(stubExceptions). It only ever goes down.
const stubExceptionCeiling = 4

// servedDispatchConfig is the dispatch surface the daemon serves.
func servedDispatchConfig(root, module string, tags []string) dispatchConfig {
	return dispatchConfig{
		Root:   root,
		Module: module,
		Tags:   tags,
		Scope:  []string{"pkg/api", "pkg/webservice"},
		Bindings: []dispatchBinding{{
			Interface: typeRef{pkg: "pkg/api/mcp", name: "ServiceProvider"},
			Impl:      typeRef{pkg: "pkg/api/daemon", name: "MCPServiceProvider"},
			WiredIn:   funcKey{Pkg: "pkg/api/daemon", Recv: "Daemon", Name: "createMCPServer"},
			Into:      funcKey{Pkg: "pkg/api/mcp", Name: "NewServer"},
			Arg:       0,
		}},
		Transports: []dispatchTransport{
			{Name: "QUIC", Roots: []funcKey{{Pkg: "pkg/api/daemon", Recv: "QUICServiceHandler", Name: "HandleRequest"}}},
			{Name: "gRPC", Register: []string{"pkg/api/daemon"}},
			{Name: "REST", Roots: []funcKey{
				{Pkg: "pkg/api/daemon", Recv: "RESTServer", Name: "*"},
				{Pkg: "pkg/webservice/v1", Recv: "Router", Name: "RegisterRoutes"},
			}},
			{Name: "MCP", Roots: []funcKey{{Pkg: "pkg/api/mcp", Recv: "ToolRegistry", Name: "ExecuteTool"}}},
		},
	}
}

// fixtureDispatchConfig is the same surface over testdata/dispatch.
func fixtureDispatchConfig() dispatchConfig {
	return dispatchConfig{
		Root:   filepath.Join("testdata", "dispatch"),
		Module: "example.test/dispatch",
		Scope:  []string{"quicsvc", "server", "clusterstub", "clusterreal"},
		Bindings: []dispatchBinding{{
			Interface: typeRef{pkg: "quicsvc", name: "Backend"},
			Impl:      typeRef{pkg: "quicsvc", name: "Store"},
			WiredIn:   funcKey{Pkg: "quicsvc", Name: "New"},
			Into:      funcKey{Pkg: "quicsvc", Name: "wrap"},
			Arg:       0,
		}},
		Transports: []dispatchTransport{
			{Name: "QUIC", Roots: []funcKey{{Pkg: "quicsvc", Recv: "Handler", Name: "HandleRequest"}}},
			{Name: "gRPC", Register: []string{"server"}},
		},
	}
}

// checkStubExceptions matches findings against the exception table on
// operation and file:line, both ways.
func checkStubExceptions(findings []dispatchFinding, exceptions []stubException) []error {
	type key struct{ op, at string }
	excepted := map[key]bool{}
	for _, e := range exceptions {
		excepted[key{e.Operation, e.At}] = true
	}
	live := map[key]bool{}
	var errs []error
	for _, f := range findings {
		live[key{f.Operation, f.At}] = true
		if !excepted[key{f.Operation, f.At}] {
			errs = append(errs, &DispatchStubError{Operation: f.Operation, At: f.At, Kind: f.Kind})
		}
	}
	for _, e := range exceptions {
		if !live[key{e.Operation, e.At}] {
			errs = append(errs, &StaleStubExceptionError{Operation: e.Operation, At: e.At})
		}
	}
	return errs
}

// servedBuildTags returns the -tags this test binary was built with, so the
// check reads the files of the build the daemon serves.
func servedBuildTags(t *testing.T) []string {
	t.Helper()
	var settings []debug.BuildSetting
	if info, ok := debug.ReadBuildInfo(); ok {
		settings = info.Settings
	}
	root := moduleRoot(t)
	tags, err := resolveServedTags(settings, func() (string, error) { return makefileBuildTags(root) })
	if err != nil {
		t.Fatalf("%v; run it as: make test-pkg PKG=./pkg/arch/", err)
	}
	return tags
}

// resolveServedTags returns the served build's tag set: the -tags this test
// binary was built with, or, for a binary built with none (a plain
// `go test ./pkg/arch/`, as lane-verify's touched-package gate runs it,
// #2671), the set the Makefile composes for every `go build`/`go test`. An
// untagged walk would parse a build no transport serves, so an empty or
// unreadable Makefile set is an error, never an empty tag list.
func resolveServedTags(settings []debug.BuildSetting, makefileTags func() (string, error)) ([]string, error) {
	for _, s := range settings {
		if s.Key == "-tags" && s.Value != "" {
			return strings.Split(s.Value, ","), nil
		}
	}
	out, err := makefileTags()
	if err != nil {
		return nil, fmt.Errorf("test binary carries no -tags and the Makefile's build tags are unreadable: %w", err)
	}
	tags := strings.Fields(out)
	if len(tags) == 0 {
		return nil, errors.New("test binary carries no -tags and the Makefile composes no build tags")
	}
	return tags, nil
}

// makefileBuildTags runs `make print-build-tags` in the module root: the one
// place the served tag set is composed (BUILD_TAGS, GO_BUILD_TAGS included),
// and keys Go's test cache on what that make read (makeRun).
func makefileBuildTags(root string) (string, error) {
	tags, _, err := makeRun(root, func(name string) { os.LookupEnv(name) })
	return tags, err
}

// makeControlEnv names the variables GNU make takes its options, command-line
// overrides and extra makefiles from. Any of them can change BUILD_TAGS
// without a word of the Makefile changing (MAKEFLAGS='BUILD_TAGS=' empties it).
var makeControlEnv = []string{"MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKELEVEL", "MAKEOVERRIDES"}

// makeWord matches every word a makefile could name a variable with.
var makeWord = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// makeInputsTarget is the rule makeRun adds with --eval to have make print the
// makefiles it read: $(MAKEFILE_LIST) expanded in a recipe is the complete
// list, MAKEFILES entries and includes through $(MAKEFILE_LIST) included.
const makeInputsTarget = "dispatch-gate-makefiles"

// makeInputsPrefix starts the line the makeInputsTarget rule prints.
const makeInputsPrefix = "dispatch-gate-makefiles:"

// makeRun runs `make print-build-tags` in root and returns the tag set it
// prints and the makefiles make read, which it then reads in this process
// with every environment variable make could take a value from (makeInputs,
// #3229, #3249). Make resolves its own inputs, so whatever make accepts (an
// include with a comment, a path built from $(MAKEFILE_LIST), a file named by
// MAKEFILES) never stops the recipe from running, and every file it loaded
// keys the cache. lookup is os.LookupEnv but for tests.
func makeRun(root string, lookup func(name string)) (tags string, read []string, err error) {
	cmd := exec.Command("make", "-s", "--no-print-directory", "-j1",
		"--eval", makeInputsTarget+": ; @echo '"+makeInputsPrefix+" $(MAKEFILE_LIST)'",
		"print-build-tags", makeInputsTarget)
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, runErr := cmd.Output()
	// The variables are looked up even when make fails: the cache must key
	// a refusal on them too.
	lookupMakeEnv(lookup)
	if runErr != nil {
		return "", nil, fmt.Errorf("make print-build-tags in %s: %w: %s", root, runErr, strings.TrimSpace(stderr.String()))
	}
	var body []string
	var list []string
	listed := false
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, makeInputsPrefix); ok {
			list, listed = append(list, strings.Fields(rest)...), true
		} else {
			body = append(body, line)
		}
	}
	if !listed {
		return "", nil, fmt.Errorf("make in %s printed no %q line: %q", root, makeInputsPrefix, out)
	}
	read, outside, err := makeInputs(root, list, lookup)
	if err != nil {
		return "", read, err
	}
	if outside {
		if err := markUncached(root); err != nil {
			return "", read, fmt.Errorf("mark the untagged run uncached: %w", err)
		}
	}
	return strings.Join(body, "\n"), read, nil
}

// lookupMakeEnv looks up every variable set now (a changed or removed value)
// and make's own control variables.
func lookupMakeEnv(lookup func(name string)) {
	for _, kv := range os.Environ() {
		if name, _, ok := strings.Cut(kv, "="); ok && name != "" {
			lookup(name)
		}
	}
	for _, name := range makeControlEnv {
		lookup(name)
	}
}

// makeInputs reads, in this process, the makefiles make reported reading
// (relative names are relative to root) and looks up every word in them: a
// variable set later that a makefile reads. Go's test-result cache keys a run
// on the files under the module root the test opens and the variables it
// looks up, never on a child process's, so without this an untagged run would
// reuse a pass recorded under a different tag set. It returns the makefiles
// read and whether any of them, or a MAKEFILES entry, is outside root, where
// the cache cannot see a change (makeRun then marks the run uncached).
func makeInputs(root string, makefiles []string, lookup func(name string)) (read []string, outside bool, err error) {
	seen := map[string]bool{}
	for _, mf := range makefiles {
		if seen[mf] {
			continue
		}
		seen[mf] = true
		path := makePath(root, mf)
		outside = outside || !insideRoot(root, path)
		data, err := os.ReadFile(path)
		if err != nil {
			return read, outside, fmt.Errorf("read the makefiles make print-build-tags read: %w", err)
		}
		read = append(read, mf)
		for _, word := range makeWord.FindAllString(string(data), -1) {
			lookup(word)
		}
	}
	// A MAKEFILES entry make skipped because it is missing is still an
	// input: creating it changes the tags.
	for _, mf := range strings.Fields(os.Getenv("MAKEFILES")) {
		path := makePath(root, mf)
		if !insideRoot(root, path) {
			outside = true
			continue
		}
		_, _ = os.Stat(path)
	}
	return read, outside, nil
}

// makePath resolves a makefile name make printed, relative to root.
func makePath(root, name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(root, name)
}

// insideRoot reports whether path is under root: Go's test cache rechecks
// only the files under the module root a test opened.
func insideRoot(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// makeUncachedMarker is the file, under make's root (tmp/ is ignored by git),
// that markUncached writes.
const makeUncachedMarker = "tmp/dispatch-gate/uncached"

// markUncached keeps Go from caching this run: the test opens a file under
// the module root dated in the future, and go test records no result for a
// run that read a file modified less than seconds ago. It is used when make
// read a makefile outside the module root, whose changes the cache cannot
// see (#3249).
func markUncached(root string) error {
	path := filepath.Join(root, makeUncachedMarker)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte("make read a makefile outside the module root: this run is not cached\n"), 0o644); err != nil {
		return err
	}
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		return err
	}
	_, err := os.ReadFile(path)
	return err
}

// modulePath reads the module path from go.mod.
func modulePath(t *testing.T, root string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.TrimSpace(rest)
		}
	}
	t.Fatalf("go.mod has no module line")
	return ""
}

// fixtureLine returns "rel:line" for the fixture line carrying marker.
func fixtureLine(t *testing.T, rel, marker string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "dispatch", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read fixture %s: %v", rel, err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, marker) {
			return rel + ":" + strconv.Itoa(i+1)
		}
	}
	t.Fatalf("fixture %s has no line marked %q", rel, marker)
	return ""
}

func findingAt(findings []dispatchFinding, op, at string) bool {
	for _, f := range findings {
		if f.Operation == op && f.At == at {
			return true
		}
	}
	return false
}

// TestDispatchedOperationsReachRealImplementations is the check itself.
func TestDispatchedOperationsReachRealImplementations(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	cfg := servedDispatchConfig(root, modulePath(t, root), servedBuildTags(t))
	rep := runDispatchCheck(cfg)
	for _, err := range rep.Errs {
		t.Error(err)
	}
	for _, tr := range cfg.Transports {
		t.Logf("%s: %d operations reached", tr.Name, rep.Operations[tr.Name])
		if rep.Operations[tr.Name] == 0 {
			t.Errorf("%s: the walk reached no operations; its roots no longer match the served dispatch", tr.Name)
		}
	}
	for _, err := range checkStubExceptions(rep.Findings, stubExceptions) {
		t.Error(err)
	}
}

// TestDispatchCheck_ReportsDispatchedStub covers a stub switch arm and a stub
// handler reached through an interface field, and holds that a 501 answered
// on a guard branch before real work is not a stub.
func TestDispatchCheck_ReportsDispatchedStub(t *testing.T) {
	rep := runDispatchCheck(fixtureDispatchConfig())
	if len(rep.Errs) != 0 {
		t.Fatalf("fixture check errors: %v", errors.Join(rep.Errs...))
	}
	arm := fixtureLine(t, "quicsvc/handler.go", "stub: arm")
	handler := fixtureLine(t, "quicsvc/store.go", "stub: handler")
	errs := checkStubExceptions(rep.Findings, nil)
	for _, want := range []dispatchFinding{
		{Operation: "QUIC wire.OpDelete", At: arm},
		{Operation: "QUIC wire.OpGet", At: handler},
	} {
		var stub *DispatchStubError
		found := false
		for _, err := range errs {
			if errors.As(err, &stub) && stub.Operation == want.Operation && stub.At == want.At {
				found = true
			}
		}
		if !found {
			t.Errorf("no DispatchStubError for %s at %s; got %v", want.Operation, want.At, errors.Join(errs...))
		}
	}
	for _, f := range rep.Findings {
		if f.Operation == "QUIC wire.OpList" || strings.Contains(f.Operation, "Unknown") {
			t.Errorf("guarded 501 or unknown-opcode fallback reported as a stub: %+v", f)
		}
	}
}

// TestDispatchCheck_ResolvesSameNameConstructorByImport registers the stub
// one of two same-named constructors builds and expects the findings in that
// package, never in the real one.
func TestDispatchCheck_ResolvesSameNameConstructorByImport(t *testing.T) {
	rep := runDispatchCheck(fixtureDispatchConfig())
	if len(rep.Errs) != 0 {
		t.Fatalf("fixture check errors: %v", errors.Join(rep.Errs...))
	}
	join := fixtureLine(t, "clusterstub/service.go", "stub: producer")
	leave := fixtureLine(t, "gen/gen.go", "stub: embedded")
	if !findingAt(rep.Findings, "gRPC ClusterService/Join", join) {
		t.Errorf("Join stub not reported at %s; findings %+v", join, rep.Findings)
	}
	if !findingAt(rep.Findings, "gRPC ClusterService/Leave", leave) {
		t.Errorf("embedded Leave not reported at %s; findings %+v", leave, rep.Findings)
	}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.At, "clusterreal/") || f.Operation == "gRPC ClusterService/Status" {
			t.Errorf("finding resolved to the wrong package or an overridden method: %+v", f)
		}
	}
}

// TestDispatchCheck_ReportsStaleException holds that an exception no live
// stub matches fails the check, while matched ones pass.
func TestDispatchCheck_ReportsStaleException(t *testing.T) {
	rep := runDispatchCheck(fixtureDispatchConfig())
	exceptions := make([]stubException, 0, len(rep.Findings)+1)
	for _, f := range rep.Findings {
		exceptions = append(exceptions, stubException{Operation: f.Operation, At: f.At, Reason: "fixture"})
	}
	stale := fixtureLine(t, "quicsvc/handler.go", "real: list")
	exceptions = append(exceptions, stubException{Operation: "QUIC wire.OpList", At: stale, Reason: "fixture"})
	errs := checkStubExceptions(rep.Findings, exceptions)
	if len(errs) != 1 {
		t.Fatalf("want exactly the stale exception, got %v", errors.Join(errs...))
	}
	var staleErr *StaleStubExceptionError
	if !errors.As(errs[0], &staleErr) || staleErr.At != stale {
		t.Fatalf("want StaleStubExceptionError at %s, got %v", stale, errs[0])
	}
}

// TestDispatchCheck_ReportsUnverifiedBinding holds that an interface binding
// the wiring site does not make is an error, not a silent assumption.
func TestDispatchCheck_ReportsUnverifiedBinding(t *testing.T) {
	cfg := fixtureDispatchConfig()
	cfg.Bindings[0].Impl = typeRef{pkg: "quicsvc", name: "Handler"}
	rep := runDispatchCheck(cfg)
	var bindErr *DispatchBindingError
	if !errors.As(errors.Join(rep.Errs...), &bindErr) {
		t.Fatalf("want DispatchBindingError, got %v", errors.Join(rep.Errs...))
	}
	if findingAt(rep.Findings, "QUIC wire.OpGet", fixtureLine(t, "quicsvc/store.go", "stub: handler")) {
		t.Errorf("handler behind an unverified binding was resolved anyway")
	}
}

// TestDispatchCheck_ReportsUnresolvedRegistration holds that a registered
// service whose implementation type cannot be inferred is an error.
func TestDispatchCheck_ReportsUnresolvedRegistration(t *testing.T) {
	cfg := fixtureDispatchConfig()
	cfg.Transports = []dispatchTransport{{Name: "gRPC", Register: []string{"badserver"}}}
	rep := runDispatchCheck(cfg)
	var unresolved *DispatchUnresolvedError
	if !errors.As(errors.Join(rep.Errs...), &unresolved) {
		t.Fatalf("want DispatchUnresolvedError, got %v", errors.Join(rep.Errs...))
	}
	if want := fixtureLine(t, "badserver/server.go", "unresolved: impl"); unresolved.At != want {
		t.Errorf("unresolved at %s, want %s", unresolved.At, want)
	}
}

// TestDispatchCheck_ReportsMissingPackage holds that a root the check cannot
// load is an error rather than an empty, passing walk.
func TestDispatchCheck_ReportsMissingPackage(t *testing.T) {
	cfg := fixtureDispatchConfig()
	cfg.Transports = []dispatchTransport{{Name: "QUIC", Roots: []funcKey{{Pkg: "missing", Recv: "Handler", Name: "HandleRequest"}}}}
	rep := runDispatchCheck(cfg)
	var srcErr *DispatchSourceError
	if !errors.As(errors.Join(rep.Errs...), &srcErr) {
		t.Fatalf("want DispatchSourceError, got %v", errors.Join(rep.Errs...))
	}
}

var exceptionAt = regexp.MustCompile(`^[\w./-]+\.go:[1-9][0-9]*$`)

// TestStubExceptions_WellFormed holds the table's shape: it matches its
// ceiling, every entry is complete, and none is listed twice.
func TestStubExceptions_WellFormed(t *testing.T) {
	if len(stubExceptions) != stubExceptionCeiling {
		t.Errorf("stubExceptions has %d entries, ceiling is %d; the table only shrinks — lower the ceiling with it",
			len(stubExceptions), stubExceptionCeiling)
	}
	seen := map[string]bool{}
	for _, e := range stubExceptions {
		if e.Operation == "" || e.Reason == "" || !exceptionAt.MatchString(e.At) {
			t.Errorf("incomplete stub exception %+v", e)
		}
		if seen[e.Operation+"@"+e.At] {
			t.Errorf("duplicate stub exception %s at %s", e.Operation, e.At)
		}
		seen[e.Operation+"@"+e.At] = true
	}
}

// A binary built with -tags walks exactly that set; the Makefile is not read.
func TestResolveServedTags_BinaryTags(t *testing.T) {
	tags, err := resolveServedTags(
		[]debug.BuildSetting{{Key: "-tags", Value: "quic,rest"}},
		func() (string, error) { t.Fatal("the Makefile was read for a tagged binary"); return "", nil },
	)
	if err != nil || strings.Join(tags, " ") != "quic rest" {
		t.Fatalf("tags = %q, err = %v; want [quic rest]", tags, err)
	}
}

// An untagged binary (#2671) walks the Makefile's set.
func TestResolveServedTags_UntaggedUsesMakefile(t *testing.T) {
	tags, err := resolveServedTags(
		[]debug.BuildSetting{{Key: "-tags", Value: ""}},
		func() (string, error) { return "iam rest quic\n", nil },
	)
	if err != nil || strings.Join(tags, " ") != "iam rest quic" {
		t.Fatalf("tags = %q, err = %v; want [iam rest quic]", tags, err)
	}
}

// With no tags from either source the check refuses to walk an unserved build.
func TestResolveServedTags_RefusesWithoutTags(t *testing.T) {
	makeErr := errors.New("make: not found")
	if _, err := resolveServedTags(nil, func() (string, error) { return "", makeErr }); !errors.Is(err, makeErr) {
		t.Errorf("unreadable Makefile: err = %v; want it wrapping %v", err, makeErr)
	}
	if _, err := resolveServedTags(nil, func() (string, error) { return " \n", nil }); err == nil {
		t.Error("empty Makefile set: err = nil; want a refusal")
	}
}

// The Makefile composes the served set from this module root.
func TestMakefileBuildTags_ReadsServedSet(t *testing.T) {
	if err := servedSetCarries(moduleRoot(t), "quic"); err != nil {
		t.Error(err)
	}
}

// servedSetCarries checks that the served tag set composed in root's Makefile
// carries tag. With make on PATH it asks make (print-build-tags); without it
// it reads the Makefile's base BUILD_TAGS assignment, so the check runs on a
// host with no make and still fails when the set lacks the tag.
func servedSetCarries(root, tag string) error {
	var tags []string
	source := "make print-build-tags"
	if _, err := exec.LookPath("make"); err == nil {
		out, err := makefileBuildTags(root)
		if err != nil {
			return err
		}
		tags = strings.Fields(out)
	} else {
		source = "the Makefile's base BUILD_TAGS"
		if tags, err = makefileBaseTags(root); err != nil {
			return err
		}
	}
	for _, t := range tags {
		if t == tag {
			return nil
		}
	}
	return fmt.Errorf("%s = %q; want it to carry %s", source, tags, tag)
}

// makefileBaseTags reads the unconditional `BUILD_TAGS :=` assignment in
// root's Makefile: the tags every build serves, whatever the WITH_* switches.
func makefileBaseTags(root string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		name, value, ok := strings.Cut(makeStripComment(line), ":=")
		if ok && strings.TrimRight(name, " \t") == "BUILD_TAGS" {
			return strings.Fields(value), nil
		}
	}
	return nil, errors.New("the Makefile has no top-level BUILD_TAGS := assignment")
}

// makeStripComment drops a makefile line's comment the way make does: from
// the first # not escaped as \#, so a tag named only in a comment is not
// part of the value (#3249).
func makeStripComment(line string) string {
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '#':
			return line[:i]
		}
	}
	return line
}

// TestMakefileBuildTags_WithoutMake: with PATH holding no make, the served-set
// check still reads the Makefile and still fails on a set without the tag,
// and the untagged dispatch gate refuses rather than guessing a tag set.
func TestMakefileBuildTags_WithoutMake(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if _, err := exec.LookPath("make"); err == nil {
		t.Fatal("make still found with PATH emptied")
	}
	root := moduleRoot(t)
	if err := servedSetCarries(root, "quic"); err != nil {
		t.Errorf("served set without make: %v", err)
	}
	if err := servedSetCarries(root, "no_such_tag_3229"); err == nil {
		t.Error("served set without make: err = nil for a tag the Makefile lacks; want a failure")
	}
	fixture := t.TempDir()
	if err := os.WriteFile(filepath.Join(fixture, "Makefile"), []byte("WITH_X ?= 0\nBUILD_TAGS := rest mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := servedSetCarries(fixture, "quic"); err == nil {
		t.Error("fixture Makefile without quic: err = nil; want a failure")
	}
	// quic named only in the assignment's comment is not in the set make
	// composes (#3249); an escaped \# is part of the value.
	if err := os.WriteFile(filepath.Join(fixture, "Makefile"), []byte("BUILD_TAGS := rest mcp # quic\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := servedSetCarries(fixture, "quic"); err == nil {
		t.Error("fixture Makefile with quic only in a comment: err = nil; want a failure")
	}
	if err := servedSetCarries(fixture, "mcp"); err != nil {
		t.Errorf("fixture Makefile with a comment: %v", err)
	}
	if got := strings.Join(strings.Fields(makeStripComment(`TAGS := a\#b c # d`)), " "); got != `TAGS := a\#b c` {
		t.Errorf("makeStripComment = %q; want the value up to the unescaped #", got)
	}
	if _, err := resolveServedTags(nil, func() (string, error) { return makefileBuildTags(root) }); err == nil {
		t.Error("untagged gate without make: err = nil; want a refusal")
	}
}

// recordLookups returns a lookup for makeInputs and the set of names it saw.
func recordLookups() (func(string), map[string]bool) {
	seen := map[string]bool{}
	return func(name string) { seen[name] = true }, seen
}

// makeFixture writes a makefile tree under a new root and returns the root
// and a write function for it. The fixture's Makefile includes a makefile
// through $(MAKEFILE_LIST), with an inline comment, and reads EXTRA_TAGS,
// which a file named by MAKEFILES sets.
func makeFixture(t *testing.T) (root string, write func(path, body string)) {
	t.Helper()
	root = t.TempDir()
	old := time.Now().Add(-time.Hour)
	write = func(path, body string) {
		t.Helper()
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		// Go's test cache does not record a run that opened a file modified
		// in the last seconds; an old, distinct mtime per write keeps the
		// cache test deterministic.
		old = old.Add(time.Minute)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	write("Makefile", "include $(dir $(lastword $(MAKEFILE_LIST)))mk/tags.mk # the fixture's tags\n"+
		"-include mk/absent.mk\n"+
		"TAGS := base $(FIXTURE_TAGS) $(EXTRA_TAGS)\n"+
		"print-build-tags:\n\t@echo $(TAGS)\n")
	write("mk/tags.mk", "ifeq ($(WITH_FIXTURE),1)\n    FIXTURE_TAGS += fixture\nendif\n")
	return root, write
}

// TestMakeRun_KeysTheCacheOnWhatMakeReads: the untagged gate reads, in the
// test process, every makefile make loaded (an include built from
// $(MAKEFILE_LIST), a file named by MAKEFILES) and looks up every variable
// make could take the tags from, and an include carrying a comment does not
// stop make from running (#3229, #3249).
func TestMakeRun_KeysTheCacheOnWhatMakeReads(t *testing.T) {
	root, write := makeFixture(t)
	extra := filepath.Join(t.TempDir(), "extra.mk")
	write(extra, "EXTRA_TAGS := extra_one\n")
	t.Setenv("MAKEFILES", extra)
	t.Setenv("DISPATCH_PROBE_3249", "set")

	lookup, seen := recordLookups()
	tags, read, err := makeRun(root, lookup)
	if _, lookErr := exec.LookPath("make"); lookErr != nil {
		if err == nil {
			t.Fatalf("makeRun without make: err = nil, tags = %q; want a refusal", tags)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(strings.Fields(tags), " "); got != "base extra_one" {
		t.Errorf("tags = %q; want [base extra_one]", got)
	}
	if want := extra + " Makefile mk/tags.mk"; strings.Join(read, " ") != want {
		t.Errorf("makefiles read = %q; want %q", read, want)
	}
	if info, err := os.Stat(filepath.Join(root, makeUncachedMarker)); err != nil || !info.ModTime().After(time.Now()) {
		t.Errorf("a makefile outside the root was read but the run is not marked uncached: %v", err)
	}
	for _, name := range []string{"MAKEFLAGS", "MAKEFILES", "GNUMAKEFLAGS", "FIXTURE_TAGS", "TAGS", "WITH_FIXTURE", "EXTRA_TAGS", "extra_one", "DISPATCH_PROBE_3249"} {
		if !seen[name] {
			t.Errorf("%s was not looked up: a change to it would replay a cached result", name)
		}
	}

	// A content change in the MAKEFILES file, its name unchanged, changes
	// the tags, and the new content is what is read.
	write(extra, "EXTRA_TAGS := extra_two\n")
	lookup, seen = recordLookups()
	if tags, _, err = makeRun(root, lookup); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(strings.Fields(tags), " "); got != "base extra_two" || !seen["extra_two"] {
		t.Errorf("after the edit: tags = %q, extra_two looked up = %v; want [base extra_two], true", got, seen["extra_two"])
	}

	write("Makefile", "include mk/gone.mk\nprint-build-tags:\n\t@echo x\n")
	if _, _, err := makeRun(root, lookup); err == nil {
		t.Error("missing include: err = nil; want make's refusal")
	}
}

// makeRunDecls names the declarations makefileBuildTags runs on; the cache
// test compiles them into a probe module.
var makeRunDecls = map[string]bool{
	"makefileBuildTags": true, "makeRun": true, "lookupMakeEnv": true, "makeInputs": true,
	"makeControlEnv": true, "makeWord": true, "makeInputsTarget": true, "makeInputsPrefix": true,
	"makePath": true, "insideRoot": true, "makeUncachedMarker": true, "markUncached": true,
}

// probeModule writes, in root, a module whose one test prints
// makefileBuildTags(root), built from this file's own declarations.
func probeModule(t *testing.T, root string) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "dispatch_stub_test.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var src bytes.Buffer
	src.WriteString("package probe\n\nimport (\n\t\"bytes\"\n\t\"fmt\"\n\t\"os\"\n\t\"os/exec\"\n\t\"path/filepath\"\n\t\"regexp\"\n\t\"strings\"\n\t\"testing\"\n\t\"time\"\n)\n\n")
	found := 0
	for _, decl := range file.Decls {
		name := ""
		switch d := decl.(type) {
		case *ast.FuncDecl:
			name = d.Name.Name
		case *ast.GenDecl:
			if len(d.Specs) == 1 {
				if vs, ok := d.Specs[0].(*ast.ValueSpec); ok && len(vs.Names) == 1 {
					name = vs.Names[0].Name
				}
			}
		}
		if !makeRunDecls[name] {
			continue
		}
		found++
		if err := printer.Fprint(&src, fset, decl); err != nil {
			t.Fatal(err)
		}
		src.WriteString("\n\n")
	}
	if found != len(makeRunDecls) {
		t.Fatalf("found %d of the %d declarations makefileBuildTags runs on", found, len(makeRunDecls))
	}
	fmt.Fprintf(&src, "func TestProbe(t *testing.T) {\n\ttags, err := makefileBuildTags(%s)\n\tif err != nil {\n\t\tt.Fatal(err)\n\t}\n\tfmt.Printf(\"TAGS=%%s\\n\", strings.Join(strings.Fields(tags), \" \"))\n\tvar _ = bytes.MinRead\n\tvar _ = exec.Command\n\tvar _ = filepath.Join\n\tvar _ = regexp.MustCompile\n\tvar _ = os.Environ\n}\n", strconv.Quote(root))
	dir := root
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module probe\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "probe_test.go"), src.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestMakeRun_CacheRerunsOnMakefileEdit is the cache regression (#3249): Go
// replays a cached probe run while no makefile changes, re-runs it with the
// new tags when the content of a file named by an unchanged MAKEFILES value
// changes, and never replays a run that read a makefile outside the module
// root.
func TestMakeRun_CacheRerunsOnMakefileEdit(t *testing.T) {
	t.Parallel()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go not on PATH: %v", err)
	}
	dir, write := makeFixture(t)
	probeModule(t, dir)
	_, makeErr := exec.LookPath("make")

	run := func(makefiles string) (tags string, cached bool) {
		t.Helper()
		cmd := exec.Command(goTool, "test", "-v", ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "MAKEFILES="+makefiles, "GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local")
		out, err := cmd.CombinedOutput()
		if makeErr != nil {
			if err == nil {
				t.Fatalf("probe without make passed; want a refusal:\n%s", out)
			}
			return "", false
		}
		if err != nil {
			t.Fatalf("go test probe: %v\n%s", err, out)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if rest, ok := strings.CutPrefix(line, "TAGS="); ok {
				tags = rest
			}
		}
		return tags, strings.Contains(string(out), "(cached)")
	}
	expect := func(step, makefiles, want string, wantCached bool) {
		t.Helper()
		tags, cached := run(makefiles)
		if makeErr == nil && (tags != want || cached != wantCached) {
			t.Fatalf("%s: tags = %q, cached = %v; want [%s], cached = %v", step, tags, cached, want, wantCached)
		}
	}

	// A makefile under the module root: Go keys the run on its mtime and
	// size, so the run is replayed until the file changes.
	inside := filepath.Join(dir, "inside.mk")
	write(inside, "EXTRA_TAGS := inside_one\n")
	expect("first run", inside, "base inside_one", false)
	expect("unchanged makefiles", inside, "base inside_one", true)
	write(inside, "EXTRA_TAGS := inside_two\n")
	expect("after editing the MAKEFILES file", inside, "base inside_two", false)

	// A makefile outside the module root, which the cache cannot see: the
	// run is never replayed, so an edit is always read.
	outside := filepath.Join(t.TempDir(), "extra.mk")
	write(outside, "EXTRA_TAGS := extra_one\n")
	expect("outside makefile", outside, "base extra_one", false)
	expect("outside makefile again", outside, "base extra_one", false)
	write(outside, "EXTRA_TAGS := extra_two\n")
	expect("after editing the outside makefile", outside, "base extra_two", false)
}

// TestMakeRun_CoversTheServedMakefile: on the repository's Makefile the
// inputs are every makefile make loads, release-common.mk (included through
// $(MAKEFILE_LIST)) among them, and the variables BUILD_TAGS is composed
// from.
func TestMakeRun_CoversTheServedMakefile(t *testing.T) {
	lookup, seen := recordLookups()
	_, read, err := makeRun(moduleRoot(t), lookup)
	if _, lookErr := exec.LookPath("make"); lookErr != nil {
		if err == nil {
			t.Fatal("makeRun without make: err = nil; want a refusal")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(read) < 2 || read[0] != "Makefile" || !slices.Contains(read, "build/make/release-common.mk") {
		t.Errorf("makefiles read = %q; want the Makefile and every makefile it includes", read)
	}
	for _, name := range []string{"MAKEFLAGS", "BUILD_TAGS", "GO_BUILD_TAGS", "WITH_FIPS"} {
		if !seen[name] {
			t.Errorf("%s was not looked up", name)
		}
	}
}
