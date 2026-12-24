package arch

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// integrationAddressRoots are the trees whose fixtures must carry no RFC 1918
// address (#2350): the integration tests and their docs. test/integration/sdn
// has its own guard.
var integrationAddressRoots = []string{"test/integration"}

// integrationAddressSkipDirs are left to their own guard.
var integrationAddressSkipDirs = map[string]bool{
	"test/integration/sdn": true,
}

// integrationAddressSuffixes are the file kinds walked under
// integrationAddressRoots.
var integrationAddressSuffixes = []string{".go", ".sh", ".md", ".yaml", ".tmpl"}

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
	var names []string
	for _, dir := range integrationAddressRoots {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if integrationAddressSkipDirs[rel] {
					return filepath.SkipDir
				}
				return nil
			}
			for _, suffix := range integrationAddressSuffixes {
				if strings.HasSuffix(rel, suffix) {
					names = append(names, rel)
					break
				}
			}
			return nil
		})
		require.NoError(t, err)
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

// TestIntegrationFixturesCarryNoPrivateAddresses requires the integration
// tests and the test-environment unit tests to carry no RFC 1918 address:
// the repository is public, and fixtures use RFC 5737 or 198.18/15.
func TestIntegrationFixturesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	var findings []string
	for _, name := range integrationAddressFiles(t, root) {
		data, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err)
		found := privateAddressFindings(name, string(data))
		if _, exempt := integrationAddressExempt[name]; exempt {
			continue
		}
		findings = append(findings, found...)
	}
	require.Empty(t, findings, "integration fixtures must use RFC 5737 or 198.18/15 addresses, not RFC 1918")

	for name, reason := range integrationAddressExempt {
		data, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err, "exempt file %s (%s) is gone: drop the exemption", name, reason)
		require.NotEmpty(t, privateAddressFindings(name, string(data)),
			"exempt file %s (%s) carries no private address: drop the exemption", name, reason)
	}
}
