package arch

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// daemonFixturesDir holds the daemon test files whose example addresses
// must come from the documentation ranges. Every *_test.go file in it is
// covered, so a new test file is checked at once.
const daemonFixturesDir = "pkg/api/daemon"

// daemonFixturesExempt names the daemon test files that may still carry
// private addresses, each with its reason. An exemption must name a file
// that exists and still has a finding, so it cannot outlive its cause.
var daemonFixturesExempt = map[string]string{
	"zone_transports_test.go":      "asserts the numbering the zone service derives from the platform's reference plan",
	"dns_grpc_service_test.go":     "left for the next slice: the #2419 lane edits it",
	"dns_grpc_coverage_test.go":    "left for the next slice: the #2419 lane edits it",
	"dns_mcp_parity_test.go":       "left for the next slice: the #2419 lane edits it",
	"dns_transport_parity_test.go": "left for the next slice: the #2419 lane edits it",
	"quic_dns_mock_test.go":        "left for the next slice: the #2419 lane edits it",
	"quic_dns_unit_test.go":        "left for the next slice: the #2419 lane edits it",
	"mcp_service_extended_test.go": "left for the next slice: the #2419 lane edits it",
}

func TestDaemonFixturesCarryNoPrivateAddresses(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	dir := filepath.Join(root, filepath.FromSlash(daemonFixturesDir))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)

	seen := map[string]bool{}
	var findings, stale []string
	for _, entry := range entries {
		base := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(base, "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, base))
		require.NoError(t, err)
		found := privateAddressFindings(daemonFixturesDir+"/"+base, string(data))
		if _, exempt := daemonFixturesExempt[base]; exempt {
			seen[base] = true
			if len(found) == 0 {
				stale = append(stale, base+": exempt but has no private address left")
			}
			continue
		}
		findings = append(findings, found...)
	}
	for base := range daemonFixturesExempt {
		if !seen[base] {
			stale = append(stale, base+": exempt but does not exist")
		}
	}
	sort.Strings(stale)
	require.Empty(t, stale, "every daemon fixture exemption must name an existing file that still has a private address")
	require.Empty(t, findings, "daemon test fixtures must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}
