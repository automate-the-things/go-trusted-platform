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

package arch_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// publicNamesTest is the test each owner of public names declares.
const publicNamesTest = "TestPublicNames_MatchTheFile"

// publicNamesOwner is one file of public names and the package whose test
// compares it with the code.
type publicNamesOwner struct{ kind, owner, pkg string }

var publicNamesKinds = []string{
	publicnames.KindConfigKeys,
	publicnames.KindPermissions,
	publicnames.KindErrorCodes,
	publicnames.KindAudit,
	publicnames.KindMetrics,
}

var publicNamesOwners = []publicNamesOwner{
	{publicnames.KindConfigKeys, "platformd", "pkg/app"},
	{publicnames.KindConfigKeys, "gatewayd", "pkg/sdn/gateway/commands"},
	{publicnames.KindConfigKeys, "platformctl", "pkg/cli"},
	{publicnames.KindPermissions, "grpc", "pkg/api/grpc"},
	{publicnames.KindPermissions, "quic", "pkg/api/quic"},
	{publicnames.KindPermissions, "mcp", "pkg/api/mcp"},
	{publicnames.KindErrorCodes, "platform", "pkg/webservice/v1/response"},
	{publicnames.KindAudit, "gatewayd", "pkg/sdn/gateway/proxysvc"},
	{publicnames.KindAudit, "platformd", "pkg/api/daemon"},
	{publicnames.KindMetrics, "platformd", "pkg/metrics"},
	{publicnames.KindMetrics, "gatewayd", "pkg/sdn/gateway"},
}

// TestPublicNames_EachKindMatchesItsFile keeps the files of public names
// and the tests that compare them with the code together: each kind has a
// file, each file an owner whose test CI runs, and each owner its file. After
// the freeze it also compares each file with the one of the last release.
//
// Public surface guard: public-names.
func TestPublicNames_EachKindMatchesItsFile(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	ci, err := loadCITestFilter(root)
	if err != nil {
		t.Fatal(err)
	}
	reportProblems(t, checkPublicNames(root, publicNamesOwners, ci))
	testutil.CheckReleasedGolden(t, "public-names", publicNamesFacts, publicnames.Dir+"/*/*.golden")
}

// publicNamesFacts reads a file of public names: each name keeps its type. A
// default promises nothing.
func publicNamesFacts(text string) (testutil.SurfaceFacts, error) {
	facts := testutil.SurfaceFacts{Keeps: map[string]string{}}
	for _, e := range publicnames.Parse(text) {
		facts.Keeps[e.Name] = e.Type
	}
	return facts, nil
}

// TestReleasedNames compares files of public names with those of the last
// release after the freeze: a removed name, a changed type and a removed file
// fail; an added name and a changed default pass.
func TestReleasedNames(t *testing.T) {
	names := func(entries ...publicnames.Entry) string {
		text, err := publicnames.Render(publicnames.KindConfigKeys, entries)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	port := publicnames.Entry{Name: "a.port", Type: "int", Default: "1"}
	host := publicnames.Entry{Name: "a.host", Type: "string"}
	const golden = publicnames.Dir + "/configuration-keys/x.golden"
	for _, tc := range []struct {
		name, now, want string
	}{
		{"unchanged", names(port, host), ""},
		{"added", names(port, host, publicnames.Entry{Name: "a.path", Type: "string"}), ""},
		{"default", names(publicnames.Entry{Name: "a.port", Type: "int", Default: "2"}, host), ""},
		{"removed", names(port), "removed: a.host string"},
		{"type", names(publicnames.Entry{Name: "a.port", Type: "string", Default: "1"}, host), `changed: a.port: was "int", is "string"`},
		{"file removed", "", "the last release has it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				publicSurfaceListPath:               "frozen: true\nguards:\n  - id: public-names\n",
				testutil.ReleasedGoldenPath(golden): names(port, host),
			}
			if tc.now != "" {
				files[golden] = tc.now
			}
			problems, err := testutil.CompareReleasedGolden(writeFixture(t, files), "public-names", publicNamesFacts, publicnames.Dir+"/*/*.golden")
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				reportProblems(t, problems)
				return
			}
			requireProblem(t, problems, golden+": "+tc.want)
		})
	}
}

func TestPublicNames_ReportsAMissingFileOrTest(t *testing.T) {
	const ownerTest = "package fake\n\nimport \"testing\"\n\nfunc " + publicNamesTest + "(t *testing.T) {}\n"
	const names = "# header\na.key string\n"
	file := func(kind, owner string) string { return publicnames.Dir + "/" + kind + "/" + owner + ".golden" }
	root := writeFixture(t, map[string]string{
		"go.mod":                                       "module example.com/fake\n\ngo 1.22\n",
		"Makefile":                                     "TEST_SKIP := TestOther\nTEST_EXCLUDE := pkg/dropped$$\nRACE_EXCLUDE := pkg/raced$$\nTEST_UNIT_PKGS := ./pkg/ok/\n",
		"pkg/ok/names_test.go":                         ownerTest,
		"pkg/nofile/names_test.go":                     ownerTest,
		"pkg/emptyfile/names_test.go":                  ownerTest,
		"pkg/dropped/names_test.go":                    ownerTest,
		"pkg/notest/names_test.go":                     "package fake\n",
		file(publicnames.KindConfigKeys, "ok"):         names,
		file(publicnames.KindConfigKeys, "nobody"):     names,
		file(publicnames.KindPermissions, "notest"):    names,
		file(publicnames.KindPermissions, "dropped"):   names,
		file(publicnames.KindErrorCodes, "empty"):      "# header\n",
		file("no-such-kind", "ok"):                     names,
		publicnames.Dir + "/configuration-keys/ok.txt": names,
	})
	ci, err := loadCITestFilter(root)
	if err != nil {
		t.Fatal(err)
	}
	problems := checkPublicNames(root, []publicNamesOwner{
		{publicnames.KindConfigKeys, "ok", "pkg/ok"},
		{publicnames.KindPermissions, "notest", "pkg/notest"},
		{publicnames.KindPermissions, "dropped", "pkg/dropped"},
		{publicnames.KindErrorCodes, "empty", "pkg/emptyfile"},
		{publicnames.KindMetrics, "nofile", "pkg/nofile"},
	}, ci)
	for _, want := range []string{
		"configuration-keys/nobody.golden: no owner's test compares it with the code",
		"configuration-keys/ok.txt: no owner's test compares it with the code",
		"no-such-kind/ok.golden: no owner's test compares it with the code",
		"permissions/notest.golden: pkg/notest declares no " + publicNamesTest + " that CI runs",
		"permissions/dropped.golden: pkg/dropped declares no " + publicNamesTest + " that CI runs: make test drops",
		"error-codes/empty.golden: the file lists no name",
		"metrics/nofile.golden: pkg/nofile has no file",
		"audit-records: the kind has no file",
	} {
		requireProblem(t, problems, want)
	}
	if len(problems) != 8 {
		t.Fatalf("want exactly the eight problems, got %q", problems)
	}
}

// TestPublicNames_EveryAuditRecordHasAnOwner finds where the production code
// builds an audit event for the go-quicbaas SDK. The owner's test lists the
// one event its package builds, so another builder needs a listed name too.
func TestPublicNames_EveryAuditRecordHasAnOwner(t *testing.T) {
	t.Parallel()
	literals, err := publicnames.Literals("github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam", "AuditEvent")
	if err != nil {
		t.Fatal(err)
	}
	built := map[string]int{}
	for _, l := range literals {
		built[l.Dir]++
	}
	for _, o := range publicNamesOwners {
		if o.kind != publicnames.KindAudit {
			continue
		}
		if built[o.pkg] != 1 {
			t.Errorf("%s builds %d audit events and its test lists one", o.pkg, built[o.pkg])
		}
		delete(built, o.pkg)
	}
	for _, l := range literals {
		if built[l.Dir] > 0 {
			t.Errorf("%s: builds an audit event whose name no file of %s/%s lists", l.Pos, publicnames.Dir, publicnames.KindAudit)
		}
	}
}

// TestPublicNames_ChangedDefaultIsListedNotRefused shows on the platform's
// own settings that a changed default is reported by name and not refused,
// while a removed setting and a changed type are.
func TestPublicNames_ChangedDefaultIsListedNotRefused(t *testing.T) {
	text, err := os.ReadFile(filepath.Join(moduleRoot(t), filepath.FromSlash(publicnames.Dir), publicnames.KindConfigKeys, "platformd.golden"))
	if err != nil {
		t.Fatal(err)
	}
	file := publicnames.Parse(string(text))
	at := -1
	for i, e := range file {
		if e.Default != "" {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("the file lists no setting with a default")
	}
	name := file[at].Name
	change := func(edit func(*publicnames.Entry)) []publicnames.Entry {
		code := append([]publicnames.Entry(nil), file...)
		edit(&code[at])
		return code
	}

	d := publicnames.Compare(file, change(func(e *publicnames.Entry) { e.Default = "another" }))
	if d.Refused() {
		t.Errorf("a changed default is refused:\n%s", d)
	}
	if len(d.Defaults) != 1 || !strings.HasPrefix(d.Defaults[0], name+": ") {
		t.Errorf("the changed default of %s is not listed:\n%s", name, d)
	}

	d = publicnames.Compare(file, append(append([]publicnames.Entry(nil), file[:at]...), file[at+1:]...))
	if !d.Refused() || len(d.Removed) != 1 || !strings.HasPrefix(d.Removed[0], name+" ") {
		t.Errorf("the removed setting %s is not refused:\n%s", name, d)
	}

	d = publicnames.Compare(file, change(func(e *publicnames.Entry) { e.Type = "another" }))
	if !d.Refused() || len(d.Changed) != 1 || !strings.HasPrefix(d.Changed[0], name+": ") {
		t.Errorf("the changed type of %s is not refused:\n%s", name, d)
	}
}

// checkPublicNames names each kind without a file, each file without an
// owner and each owner without a file or a test that CI runs.
func checkPublicNames(root string, owners []publicNamesOwner, ci ciTestFilter) []string {
	bctx, err := ciBuildContext()
	if err != nil {
		return []string{fmt.Sprintf("public names: %v", err)}
	}
	var problems []string
	owned := map[string]bool{}
	kinds := map[string]bool{}
	for _, o := range owners {
		rel := o.kind + "/" + o.owner + ".golden"
		owned[rel] = true
		kinds[o.kind] = true
		text, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(publicnames.Dir), o.kind, o.owner+".golden"))
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: %s has no file under %s; write it with: %s", rel, o.pkg, publicnames.Dir, publicnames.RewriteCommand))
		case len(publicnames.Parse(string(text))) == 0:
			problems = append(problems, rel+": the file lists no name")
		}
		declared, notRun, err := declaredTestFuncs(bctx, ci, root, o.pkg)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: %v", rel, err))
		case !declared[publicNamesTest]:
			why := ""
			if reason := notRun[publicNamesTest]; reason != "" {
				why = ": " + reason
			}
			problems = append(problems, fmt.Sprintf("%s: %s declares no %s that CI runs%s", rel, o.pkg, publicNamesTest, why))
		}
	}
	for _, kind := range publicNamesKinds {
		if !kinds[kind] {
			problems = append(problems, kind+": the kind has no file")
		}
	}
	files, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(publicnames.Dir), "*", "*"))
	if err != nil {
		return append(problems, err.Error())
	}
	for _, f := range files {
		rel := filepath.Base(filepath.Dir(f)) + "/" + filepath.Base(f)
		// The last release's file is compared by the guard, not by an owner.
		if testutil.IsReleasedGolden(rel) {
			continue
		}
		if !owned[rel] {
			problems = append(problems, rel+": no owner's test compares it with the code")
		}
	}
	return problems
}
