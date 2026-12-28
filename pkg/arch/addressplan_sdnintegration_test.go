package arch

import (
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
// file directly in test/integration/sdn to carry no RFC 1918 address.
func TestSDNIntegrationFixturesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	entries, err := os.ReadDir(filepath.Join(root, sdnIntegrationDir))
	require.NoError(t, err)
	var findings []string
	files := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		files++
		name := sdnIntegrationDir + "/" + entry.Name()
		data, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err)
		findings = append(findings, privateAddressFindings(name, string(data))...)
	}
	require.NotZero(t, files, "%s holds no Go test file", sdnIntegrationDir)
	require.Empty(t, findings, "SDN integration fixtures must use RFC 5737 or 198.18/15 addresses, not RFC 1918")
}
