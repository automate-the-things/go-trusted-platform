package arch

import (
	"bytes"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// integrationAddressRoots are the trees whose fixtures must carry no RFC 1918
// address (#2350): every text file of the integration tests, whatever its name
// (compose files, Dockerfiles and VM init scripts too).
var integrationAddressRoots = []string{"test/integration/"}

// integrationAddressTestDirs are packages whose *_test.go files are checked.
var integrationAddressTestDirs = []string{"pkg/testenv", "pkg/api/healthprobe"}

// integrationAddressExempt maps a file to the reason it may still carry a
// private address. An exempt file must exist and still have a finding.
var integrationAddressExempt = map[string]string{
	"test/integration/README.md":                 "states the default test network of pkg/testenv/network.go",
	"pkg/testenv/network_test.go":                "asserts the default test network of pkg/testenv/network.go",
	"test/integration/dns/multiprotocol_test.go": "other open work edits it",
}

// trackedFiles lists the repository-relative files Git tracks under dirs. An
// untracked file (a local Compose override) is not listed, and a tracked file
// is, whatever its directory is called (vendor and node_modules too).
func trackedFiles(t *testing.T, root string, dirs ...string) []string {
	t.Helper()
	// safe.directory: a container may run the tests over a checkout another
	// user owns.
	args := append([]string{"-c", "safe.directory=*", "-C", root, "ls-files", "-z", "--cached", "--"}, dirs...)
	cmd := exec.Command("git", args...) // #nosec G204 -- fixed git arguments
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, "git ls-files: %s", stderr.String())
	return strings.FieldsFunc(string(out), func(r rune) bool { return r == 0 })
}

// integrationAddressFiles lists the repository-relative files the guard reads.
func integrationAddressFiles(t *testing.T, root string) []string {
	t.Helper()
	names := trackedFiles(t, root, integrationAddressRoots...)
	for _, rel := range trackedFiles(t, root, integrationAddressTestDirs...) {
		if slices.Contains(integrationAddressTestDirs, path.Dir(rel)) && strings.HasSuffix(rel, "_test.go") {
			names = append(names, rel)
		}
	}
	sort.Strings(names)
	return names
}

// TestIntegrationAddressFilesAreTheTrackedOnes pins the listing: a tracked
// fixture under vendor or node_modules is read, an untracked file is not.
func TestIntegrationAddressFilesAreTheTrackedOnes(t *testing.T) {
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput() // #nosec G204 -- fixed git arguments
		require.NoError(t, err, "git %v: %s", args, out)
	}
	write := func(names ...string) {
		t.Helper()
		for _, name := range names {
			file := filepath.Join(root, filepath.FromSlash(name))
			require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o750))
			require.NoError(t, os.WriteFile(file, []byte("fixture\n"), 0o600))
		}
	}
	tracked := []string{
		"pkg/testenv/network_test.go",
		"test/integration/app/docker-compose.yml",
		"test/integration/app/node_modules/dep/index.js",
		"test/integration/app/vendor/dep/fixture.yml",
	}
	git("init", "-q")
	write(tracked...)
	write("pkg/testenv/network.go", "pkg/testenv/sub/other_test.go")
	git("add", "--all", "--force") // whatever the host ignores globally
	write("pkg/testenv/local_test.go", "test/integration/app/docker-compose.override.yml")

	require.Equal(t, tracked, integrationAddressFiles(t, root))
}

// TestIntegrationAddressFilesCoverTheFixtures pins the guard's reach: compose
// files, Dockerfiles and extensionless scripts are among the files it reads.
func TestIntegrationAddressFilesCoverTheFixtures(t *testing.T) {
	files := integrationAddressFiles(t, repoRoot(t))
	for _, want := range []string{
		"test/integration/README.md",
		"test/integration/bmc/vbmc/Dockerfile",
		"test/integration/compute/docker-compose.yml",
		"test/integration/compute-aws/docker-compose.yml",
		"test/integration/ipsec/peer/Dockerfile",
		"test/integration/ipsec/vm/Dockerfile",
		"test/integration/ipsec/vm/init",
		"test/integration/sdn/docker-compose.yml",
		"test/integration/sdn/setup.sh",
		"test/integration/sdn/topology/docker-compose.tmpl",
		"test/integration/sdn/topology/presets.go",
	} {
		require.Contains(t, files, want)
	}
}

// TestIntegrationFixturesCarryNoPrivateAddresses requires the integration
// tests and the test-environment unit tests to carry no RFC 1918 address:
// the repository is public, and fixtures use RFC 5737 or 198.18/15.
func TestIntegrationFixturesCarryNoPrivateAddresses(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	var findings []string
	for _, name := range integrationAddressFiles(t, root) {
		if _, exempt := integrationAddressExempt[name]; exempt {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if os.IsNotExist(err) {
			continue // deleted in the working tree, still in the index
		}
		require.NoError(t, err, name)
		if bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		findings = append(findings, privateAddressFindings(name, string(data))...)
	}
	require.Empty(t, findings, "integration fixtures must use RFC 5737 or 198.18/15 addresses, not RFC 1918")

	for name, reason := range integrationAddressExempt {
		data, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err, "exempt file %s (%s) is gone: drop the exemption", name, reason)
		require.NotEmpty(t, privateAddressFindings(name, string(data)),
			"exempt file %s (%s) carries no private address: drop the exemption", name, reason)
	}
}
