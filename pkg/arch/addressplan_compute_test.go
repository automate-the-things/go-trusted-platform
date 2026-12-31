package arch

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// computeAndCommandsFixtureDirs are the packages whose test files must use
// documentation-range addresses (#2350): every *_test.go file directly in
// each directory is read, so a new test file is covered without a list
// edit.
var computeAndCommandsFixtureDirs = []string{
	"pkg/attestation/calleradmission",
	"pkg/attestation/reporting",
	"pkg/attestation/service",
	"pkg/bootstrap",
	"pkg/ca/issuance",
	"pkg/cli/commands/kube",
	"pkg/compute",
	"pkg/compute/aws",
	"pkg/compute/container",
	"pkg/compute/gcp",
	"pkg/compute/network",
	"pkg/daemon/commands",
	"pkg/device/entities",
	"pkg/platform/system",
	"pkg/qemu",
	"pkg/security/validation",
	"pkg/storage/quicbaas",
	"pkg/store/datastore/entities",
	"pkg/util",
}

// fixtureExemption lets one test function of one file name the private
// addresses in addrs, for reason. The same address elsewhere in the file,
// and any other private address in the function, is still a finding.
type fixtureExemption struct {
	file, fn string
	addrs    []string
	reason   string
}

const (
	reasonOpenPR        = "an open pull request edits this file; a later slice moves its fixtures"
	reasonExampleConfig = "it edits and reads back configs/bootstrap/pi-netboot.example.yaml, whose addresses this slice does not change"
	reasonDefaultBase   = "the plan's subnets derive from netplan.DefaultBase (pkg/sdn/netplan/number.go:84), which must be an IPv4 /8"
	reasonClassifier    = "it checks that util.IsPrivateSubnet classifies each RFC 1918 block as private, so the private values are what it tests"
)

// computeAndCommandsFixtureExemptions are the cases that keep a private
// address. Each listed address must still be in its function: one that no
// longer is leaves the list.
var computeAndCommandsFixtureExemptions = []fixtureExemption{
	{"pkg/attestation/reporting/node_source_test.go", "TestErrChannelBinding_NamesTheEndpointAndCause",
		[]string{"10.0.0.5"}, reasonOpenPR},
	{"pkg/bootstrap/example_config_test.go", "TestBootNodeVLAN405Example_NodeConfigsResolve",
		[]string{"10.0.0.0"}, reasonDefaultBase},
	{"pkg/bootstrap/example_config_test.go", "TestBootNodeVLAN405Example_DuplicateAddressRefused",
		[]string{"10.4.1.20", "10.4.1.21"}, reasonExampleConfig},
	{"pkg/bootstrap/example_config_test.go", "TestBootNodeVLAN405Example_SerialPerModel",
		[]string{"10.4.144.21", "10.4.144.22"}, reasonExampleConfig},
	{"pkg/bootstrap/example_config_test.go", "TestBootNodeVLAN405Example_DisklessImageRefused",
		[]string{"10.4.144.20"}, reasonExampleConfig},
	{"pkg/bootstrap/example_config_test.go", "TestBootNodeVLAN405Example_SDPiKeepsManualTrunk",
		[]string{"10.4.144.20"}, reasonExampleConfig},
	{"pkg/bootstrap/orchestrator_dryrun_test.go", "TestOrchestrator_DryRun_SwitchPlan",
		[]string{"10.4.6.0"}, reasonDefaultBase},
	{"pkg/platform/system/coverage_964_test.go", "TestIdentityToKeyConfigSANs",
		[]string{"10.0.0.1"}, reasonOpenPR},
	{"pkg/util/net_test.go", "TestIsPrivateSubnet_PrivateIPs",
		[]string{"10.0.0.0", "10.1.2.3", "172.16.0.0", "172.16.0.1", "172.20.0.1", "172.31.255.255", "192.168.0.0", "192.168.1.1"}, reasonClassifier},
}

// exemptAddress names one exempted address: its file, function and value.
type exemptAddress struct {
	file, fn, addr string
}

// exemptAddresses expands exemptions to a set, each value false until
// fixtureFindings meets the address.
func exemptAddresses(exemptions []fixtureExemption) map[exemptAddress]bool {
	set := map[exemptAddress]bool{}
	for _, e := range exemptions {
		for _, addr := range e.addrs {
			set[exemptAddress{e.file, e.fn, addr}] = false
		}
	}
	return set
}

// fixtureFindings returns the private-address findings of one Go file less
// the exempt ones, and marks in exempt each entry it used.
func fixtureFindings(name, data string, exempt map[exemptAddress]bool) ([]string, error) {
	found := privateAddresses(name, data)
	if len(found) == 0 {
		return nil, nil
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, data, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	// enclosing returns the top-level function whose source, from "func" to its
	// closing brace, holds the byte at offset, or "".
	enclosing := func(offset int) string {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fset.Position(fn.Pos()).Offset <= offset && offset < fset.Position(fn.End()).Offset {
				return fn.Name.Name
			}
		}
		return ""
	}
	var findings []string
	for _, p := range found {
		key := exemptAddress{name, enclosing(p.offset), p.addr}
		if _, ok := exempt[key]; ok {
			exempt[key] = true
			continue
		}
		findings = append(findings, fmt.Sprintf("%s:%d: %s", name, p.line, p.addr))
	}
	return findings, nil
}

// TestComputeAndCommandsFixturesCarryNoPrivateAddresses keeps RFC 1918
// addresses out of the compute, daemon command and related test fixtures:
// they use the RFC 5737 documentation ranges or the RFC 2544 benchmark
// range.
func TestComputeAndCommandsFixturesCarryNoPrivateAddresses(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	exempt := exemptAddresses(computeAndCommandsFixtureExemptions)
	var findings []string
	for _, dir := range computeAndCommandsFixtureDirs {
		entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
		require.NoError(t, err, dir)
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			name := dir + "/" + entry.Name()
			data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
			require.NoError(t, err)
			found, err := fixtureFindings(name, string(data), exempt)
			require.NoError(t, err)
			findings = append(findings, found...)
		}
	}
	var stale []string
	for key, used := range exempt {
		if !used {
			stale = append(stale, key.file+": "+key.fn+": "+key.addr)
		}
	}
	sort.Strings(stale)
	require.Empty(t, stale, "drop these unused addresses from computeAndCommandsFixtureExemptions")
	require.Empty(t, findings, "compute and command test fixtures must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}

// TestFixtureFindings_ExemptsOnlyTheNamedCase proves an exemption is scoped
// to its file, function and address: a private address put back anywhere else
// in the same file is reported.
func TestFixtureFindings_ExemptsOnlyTheNamedCase(t *testing.T) {
	const name = "pkg/util/net_test.go"
	exemptions := []fixtureExemption{{name, "TestClassifier", []string{"10.1.2.3"}, "the subject"}}
	const classifier = "package util\n\nfunc TestClassifier() {\n\t_ = \"10.1.2.3\"\n}\n"

	for _, tc := range []struct {
		name, file, data string
		want             []string
		used             bool
	}{
		{"the named case", name, classifier, nil, true},
		{"another function", name, classifier + "\nfunc TestLocalAddresses() {\n\t_ = \"10.0.0.5\"\n\t_ = \"10.1.2.3\"\n}\n",
			[]string{name + ":8: 10.0.0.5", name + ":9: 10.1.2.3"}, true},
		{"outside any function", name, classifier + "\nvar addr = \"10.1.2.3\"\n", []string{name + ":7: 10.1.2.3"}, true},
		{"on the line of the closing brace", name, strings.TrimSuffix(classifier, "\n") + "; var addr = \"10.1.2.3\"\n",
			[]string{name + ":5: 10.1.2.3"}, true},
		{"on the first line", name, strings.Replace(classifier, "func ", "var addr = \"10.1.2.3\"; func ", 1),
			[]string{name + ":3: 10.1.2.3"}, true},
		{"another address in the function", name, strings.ReplaceAll(classifier, "10.1.2.3", "10.1.2.4"),
			[]string{name + ":4: 10.1.2.4"}, false},
		{"another file", "pkg/util/other_test.go", classifier, []string{"pkg/util/other_test.go:4: 10.1.2.3"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exempt := exemptAddresses(exemptions)
			got, err := fixtureFindings(tc.file, tc.data, exempt)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.used, exempt[exemptAddress{name, "TestClassifier", "10.1.2.3"}])
		})
	}
}
