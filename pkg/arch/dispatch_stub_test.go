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
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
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
// place the served tag set is composed (BUILD_TAGS, GO_BUILD_TAGS included).
func makefileBuildTags(root string) (string, error) {
	if _, err := makeInputs(root, func(name string) { os.LookupEnv(name) }); err != nil {
		return "", err
	}
	cmd := exec.Command("make", "-s", "--no-print-directory", "print-build-tags")
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("make print-build-tags in %s: %w: %s", root, err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// makeControlEnv names the variables GNU make takes its options, command-line
// overrides and extra makefiles from. Any of them can change BUILD_TAGS
// without a word of the Makefile changing (MAKEFLAGS='BUILD_TAGS=' empties it).
var makeControlEnv = []string{"MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKELEVEL", "MAKEOVERRIDES"}

// makeWord matches every word a makefile could name a variable with.
var makeWord = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// makeInputs reads, in this process, everything `make print-build-tags`
// reads in its child: the Makefile and the makefiles it includes, and every
// environment variable make could take a value from (#3229). Go's test-result
// cache keys a run on the files the test opens and the variables it looks up,
// never on a child process's, so without this an untagged run would reuse a
// pass recorded under a different tag set. The variables looked up are the
// ones set now (a changed or removed value), make's own control variables,
// and every word of the makefiles (a variable set later that the Makefile
// reads). lookup is os.LookupEnv but for tests. It returns the makefiles read.
func makeInputs(root string, lookup func(name string)) ([]string, error) {
	for _, kv := range os.Environ() {
		if name, _, ok := strings.Cut(kv, "="); ok && name != "" {
			lookup(name)
		}
	}
	for _, name := range makeControlEnv {
		lookup(name)
	}
	var read []string
	seen := map[string]bool{}
	type makefile struct {
		rel      string
		optional bool // -include and sinclude: make reads it only if it exists
	}
	queue := []makefile{{rel: "Makefile"}}
	for len(queue) > 0 {
		mf := queue[0]
		queue = queue[1:]
		if seen[mf.rel] {
			continue
		}
		seen[mf.rel] = true
		path := mf.rel
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		data, err := os.ReadFile(path)
		if mf.optional && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return read, fmt.Errorf("read the makefiles make print-build-tags reads: %w", err)
		}
		rel := mf.rel
		read = append(read, rel)
		for _, word := range makeWord.FindAllString(string(data), -1) {
			lookup(word)
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch fields[0] {
			case "include", "-include", "sinclude":
				for _, f := range fields[1:] {
					if !strings.ContainsAny(f, "$*?[") {
						queue = append(queue, makefile{rel: filepath.Clean(f), optional: fields[0] != "include"})
					}
				}
			}
		}
	}
	return read, nil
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
		name, value, ok := strings.Cut(line, ":=")
		if ok && strings.TrimRight(name, " \t") == "BUILD_TAGS" {
			return strings.Fields(value), nil
		}
	}
	return nil, errors.New("the Makefile has no top-level BUILD_TAGS := assignment")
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
	if _, err := resolveServedTags(nil, func() (string, error) { return makefileBuildTags(root) }); err == nil {
		t.Error("untagged gate without make: err = nil; want a refusal")
	}
}

// recordLookups returns a lookup for makeInputs and the set of names it saw.
func recordLookups() (func(string), map[string]bool) {
	seen := map[string]bool{}
	return func(name string) { seen[name] = true }, seen
}

// TestMakeInputs_KeysTheCacheOnMakesInputs: the untagged gate looks up, in the
// test process, every variable make could take BUILD_TAGS from and reads every
// makefile, so Go's test cache re-runs it when any of them changes (#3229).
func TestMakeInputs_KeysTheCacheOnMakesInputs(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("Makefile", "include mk/tags.mk\n-include mk/absent.mk\nTAGS := base $(FIXTURE_TAGS)\nprint:\n\t@echo $(TAGS)\n")
	write("mk/tags.mk", "ifeq ($(WITH_FIXTURE),1)\n    FIXTURE_TAGS += fixture\nendif\n")
	t.Setenv("DISPATCH_PROBE_3229", "set")

	lookup, seen := recordLookups()
	read, err := makeInputs(root, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(read, " ") != "Makefile mk/tags.mk" {
		t.Errorf("makefiles read = %q; want [Makefile mk/tags.mk]", read)
	}
	for _, name := range []string{"MAKEFLAGS", "MAKEFILES", "GNUMAKEFLAGS", "FIXTURE_TAGS", "TAGS", "WITH_FIXTURE", "DISPATCH_PROBE_3229"} {
		if !seen[name] {
			t.Errorf("%s was not looked up: a change to it would replay a cached result", name)
		}
	}

	write("Makefile", "include mk/gone.mk\n")
	if _, err := makeInputs(root, lookup); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing include: err = %v; want it wrapping os.ErrNotExist", err)
	}
}

// TestMakeInputs_CoversTheServedMakefile: on the repository's Makefile the
// inputs include its included makefiles and the variables BUILD_TAGS is
// composed from.
func TestMakeInputs_CoversTheServedMakefile(t *testing.T) {
	lookup, seen := recordLookups()
	read, err := makeInputs(moduleRoot(t), lookup)
	if err != nil {
		t.Fatal(err)
	}
	if len(read) < 2 || read[0] != "Makefile" {
		t.Errorf("makefiles read = %q; want the Makefile and the makefiles it includes", read)
	}
	for _, name := range []string{"MAKEFLAGS", "BUILD_TAGS", "GO_BUILD_TAGS", "WITH_FIPS"} {
		if !seen[name] {
			t.Errorf("%s was not looked up", name)
		}
	}
}
