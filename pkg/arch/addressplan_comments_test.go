package arch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// productionExampleAddressFiles are production sources whose doc comments
// and example configurations name addresses. Their examples use the RFC 5737
// documentation ranges or the RFC 2544 benchmark range, never RFC 1918: the
// repository is public, and a deployment's real address plan comes from its
// platform configuration (PLATFORM_CONFIG_DIR) (#2350 row 2).
var productionExampleAddressFiles = []string{
	"pkg/compute/pxe/doc.go",
	"pkg/initrd/nbd_overlay_config.go",
	"pkg/ipxe/config.go",
	"pkg/sdn/arp/arp.go",
	"pkg/sdn/ipsec/config/config.go",
	"pkg/sdn/ovs/flow.go",
	"pkg/sdn/policy/quarantine.go",
}

// TestProductionExampleAddressesUseDocumentationRanges requires every file in
// productionExampleAddressFiles to exist and to carry no RFC 1918 address in
// its code, comments or doc strings.
func TestProductionExampleAddressesUseDocumentationRanges(t *testing.T) {
	root := repoRoot(t)
	var findings []string
	for _, rel := range productionExampleAddressFiles {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		require.NoError(t, err, "a listed production file is missing: %s", rel)
		findings = append(findings, privateAddressFindings(rel, string(data))...)
	}
	require.Empty(t, findings, "production comments and examples must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}
