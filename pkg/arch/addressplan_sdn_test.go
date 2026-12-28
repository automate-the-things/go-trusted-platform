package arch

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// sdnFixturePackages are the SDN data-plane packages whose test fixtures
// must use the documentation (RFC 5737), benchmark (RFC 2544) and IPv6
// documentation (RFC 3849) ranges. Every *_test.go file in each directory
// is walked, so a new test file is covered at once.
var sdnFixturePackages = []string{
	"pkg/sdn/arp",
	"pkg/sdn/openflow",
	"pkg/sdn/overlay",
	"pkg/sdn/ovs",
	"pkg/sdn/tunnel",
}

// sdnFixtureExemptions names the test files allowed to keep an RFC 1918
// address, each with the reason: only a test whose subject is private-range
// behaviour or the platform's reference address plan.
var sdnFixtureExemptions = map[string]string{}

// sdnFixtureFindings returns the private-address findings in the test files
// of dir (relative to root), and the names of the test files it read.
func sdnFixtureFindings(t *testing.T, root, dir string) (findings, files []string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
	require.NoError(t, err, "SDN fixture package %s is missing", dir)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		name := dir + "/" + e.Name()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		require.NoError(t, err)
		files = append(files, name)
		findings = append(findings, privateAddressFindings(name, string(data))...)
	}
	return findings, files
}

func TestSDNFixturesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	var findings []string
	exemptFound := map[string]bool{}
	exemptHits := map[string]bool{}
	for _, dir := range sdnFixturePackages {
		got, files := sdnFixtureFindings(t, root, dir)
		require.NotEmpty(t, files, "SDN fixture package %s has no test file", dir)
		for _, f := range files {
			if _, ok := sdnFixtureExemptions[f]; ok {
				exemptFound[f] = true
			}
		}
		for _, f := range got {
			file, _, _ := strings.Cut(f, ":")
			if _, ok := sdnFixtureExemptions[file]; ok {
				exemptHits[file] = true
				continue
			}
			findings = append(findings, f)
		}
	}
	var stale []string
	for f := range sdnFixtureExemptions {
		if !exemptFound[f] {
			stale = append(stale, f+": exempt but absent")
		} else if !exemptHits[f] {
			stale = append(stale, f+": exempt but has no private address left")
		}
	}
	sort.Strings(stale)
	require.Empty(t, stale, "drop SDN fixture exemptions that no longer apply")
	require.Empty(t, findings, "SDN test fixtures must use RFC 5737, RFC 2544 or RFC 3849 addresses, not RFC 1918")
}
