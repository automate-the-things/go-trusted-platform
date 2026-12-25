package arch

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// appFixtureDirs are the directories whose test files must take their
// example addresses from the documentation ranges (RFC 5737, RFC 2544,
// RFC 3849), never from RFC 1918. Only the test files directly in each
// directory are read, not its subdirectories.
var appFixtureDirs = []string{
	"cmd/deployer-pin",
	"cmd/platformctl",
	"pkg/app",
	"pkg/app/backends",
}

// appFixtureExemptions are the test files in appFixtureDirs that still
// carry a private address, each with its reason. An exempt file that is gone
// or no longer has a finding fails the guard, so the list only shrinks.
var appFixtureExemptions = map[string]string{
	"pkg/app/bmc_enroll_test.go":   "an open pull request edits this file; a later slice of #2350 changes it",
	"pkg/app/coverage_964_test.go": "an open pull request edits this file; a later slice of #2350 changes it",
}

// appFixtureFindings walks the test files directly in appFixtureDirs below
// root and returns their private address findings, keyed by file.
func appFixtureFindings(t *testing.T, root string) map[string][]string {
	t.Helper()
	byFile := map[string][]string{}
	for _, dir := range appFixtureDirs {
		base := filepath.Join(root, filepath.FromSlash(dir))
		err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != base {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			name := dir + "/" + d.Name()
			if found := privateAddressFindings(name, string(data)); len(found) > 0 {
				byFile[name] = found
			}
			return nil
		})
		require.NoError(t, err, dir)
	}
	return byFile
}

// TestAppFixturesCarryNoPrivateAddresses requires the app, platformctl and
// deployer-pin test fixtures to carry no RFC 1918 address (#2350): the
// repository is public.
func TestAppFixturesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	byFile := appFixtureFindings(t, root)

	var findings []string
	for name, found := range byFile {
		if _, exempt := appFixtureExemptions[name]; exempt {
			continue
		}
		findings = append(findings, found...)
	}
	sort.Strings(findings)
	require.Empty(t, findings, "test fixtures must use RFC 5737, RFC 2544 or RFC 3849 addresses, not RFC 1918")

	var stale []string
	for name, reason := range appFixtureExemptions {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); err != nil {
			stale = append(stale, name+": exempt ("+reason+") but absent")
			continue
		}
		if len(byFile[name]) == 0 {
			stale = append(stale, name+": exempt ("+reason+") but has no private address left")
		}
	}
	sort.Strings(stale)
	require.Empty(t, stale, "drop the exemption of a file that no longer needs it")
}
