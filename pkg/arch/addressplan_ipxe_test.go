package arch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// ipxeRefusalSubjects are the private addresses a pkg/ipxe test names because
// the refusal of a private address is what it proves: the HTTP proxy refuses
// an RFC 1918 destination. They are not part of any address plan.
var ipxeRefusalSubjects = map[string]bool{
	"pkg/ipxe/http_server_test.go: 10.0.0.1": true,
}

// TestIPXECarriesNoPrivateAddresses keeps the PXE server's code, fixtures
// and comments on the RFC 5737 documentation ranges or the RFC 2544
// benchmark range: the repository is public, and a deployment's real
// address plan comes from its platform configuration (#2350 row 2).
func TestIPXECarriesNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	entries, err := os.ReadDir(filepath.Join(root, "pkg", "ipxe"))
	require.NoError(t, err)
	var findings []string
	scanned := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		name := "pkg/ipxe/" + entry.Name()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		require.NoError(t, err)
		scanned++
		for _, finding := range privateAddressFindings(name, string(data)) {
			if ipxeRefusalSubjects[name+": "+finding[strings.LastIndex(finding, " ")+1:]] {
				continue
			}
			findings = append(findings, finding)
		}
	}
	require.NotZero(t, scanned, "pkg/ipxe has no Go files to scan")
	require.Empty(t, findings, "pkg/ipxe code, fixtures and comments must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}
