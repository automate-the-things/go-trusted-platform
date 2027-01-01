package arch

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// sdnIntegrationDir holds the SDN integration tests. Their fixture addresses
// must come from RFC 5737 or 198.18/15, never from RFC 1918 (#2350): the
// repository is public.
const sdnIntegrationDir = "test/integration/sdn"

// TestSDNIntegrationFixturesCarryNoPrivateAddresses requires every Go test
// file under test/integration/sdn, its sub-packages (mock_bgp, topology,
// stress) included, to carry no RFC 1918 address.
func TestSDNIntegrationFixturesCarryNoPrivateAddresses(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	var findings []string
	scanned := map[string]bool{}
	err := filepath.WalkDir(filepath.Join(root, sdnIntegrationDir), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned[name] = true
		findings = append(findings, privateAddressFindings(name, string(data))...)
		return nil
	})
	require.NoError(t, err)
	require.Contains(t, scanned, sdnIntegrationDir+"/overlay_multiprotocol_test.go")
	require.Contains(t, scanned, sdnIntegrationDir+"/mock_bgp/mock_bgp_test.go",
		"the sdn integration target runs mock_bgp, so the guard must scan it")
	require.Empty(t, findings, "SDN integration fixtures must use RFC 5737 or 198.18/15 addresses, not RFC 1918")
}
