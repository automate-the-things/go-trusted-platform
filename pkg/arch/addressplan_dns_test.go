package arch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// dnsDefaultsAddressFiles are the DNS service's shipped defaults, the page
// that documents them and the example server configurations that copy them.
// The internal server's defaults forward to no upstream and its name servers
// resolve to the ${PRIVATE_IPv4} macro, so none of them names a site
// address.
var dnsDefaultsAddressFiles = []string{
	"pkg/dns/config.go",
	"docs/dns/configuration.md",
	"examples/dev.example.com/server/config.yaml",
	"examples/baremetal/public/server/config.yaml",
}

func TestDNSDefaultsCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	var findings []string
	for _, name := range dnsDefaultsAddressFiles {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		require.NoError(t, err)
		findings = append(findings, privateAddressFindings(name, string(data))...)
	}
	require.Empty(t, findings, "DNS defaults, their docs and the example server configurations must name no RFC 1918 address")
}
