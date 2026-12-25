package arch

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// integrationAddressRoots are the trees whose fixtures must carry no RFC 1918
// address (#2350): every text file of the integration tests, whatever its name
// (compose files, Dockerfiles and VM init scripts too). test/integration/sdn
// has its own guard.
var integrationAddressRoots = []string{"test/integration/"}

// integrationAddressSkipDirs are left to their own guard.
var integrationAddressSkipDirs = []string{"test/integration/sdn/"}

// integrationAddressTestDirs are packages whose *_test.go files are checked.
var integrationAddressTestDirs = []string{"pkg/testenv", "pkg/api/healthprobe"}

// integrationAddressExempt maps a file to the reason it may still carry a
// private address. An exempt file must exist and still have a finding.
var integrationAddressExempt = map[string]string{
	"test/integration/README.md":                 "states the default test network of pkg/testenv/network.go",
	"pkg/testenv/network_test.go":                "asserts the default test network of pkg/testenv/network.go",
	"test/integration/dns/multiprotocol_test.go": "other open work edits it",
}

// integrationAddressFiles lists the repository-relative files the guard reads.
func integrationAddressFiles(t *testing.T, root string) []string {
	t.Helper()
	all, err := vethTreeFiles(root)
	require.NoError(t, err)
	hasPrefix := func(rel string, dirs []string) bool {
		return slices.ContainsFunc(dirs, func(dir string) bool { return strings.HasPrefix(rel, dir) })
	}
	var names []string
	for _, rel := range all {
		if hasPrefix(rel, integrationAddressRoots) && !hasPrefix(rel, integrationAddressSkipDirs) {
			names = append(names, rel)
		}
	}
	for _, dir := range integrationAddressTestDirs {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		require.NoError(t, err)
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), "_test.go") {
				names = append(names, dir+"/"+entry.Name())
			}
		}
	}
	sort.Strings(names)
	return names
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
	} {
		require.Contains(t, files, want)
	}
	for _, name := range files {
		require.False(t, strings.HasPrefix(name, "test/integration/sdn/"), "%s has its own guard", name)
	}
}

// TestIntegrationFixturesCarryNoPrivateAddresses requires the integration
// tests and the test-environment unit tests to carry no RFC 1918 address:
// the repository is public, and fixtures use RFC 5737 or 198.18/15.
func TestIntegrationFixturesCarryNoPrivateAddresses(t *testing.T) {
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
