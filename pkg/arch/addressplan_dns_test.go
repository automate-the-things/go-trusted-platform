package arch

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// dnsAddressTrees are the DNS package and its docs: the default
// configuration's forwarders and name-server records, every test fixture and
// every documented default use documentation-range addresses (#2350 row 2).
var dnsAddressTrees = []string{
	"pkg/dns",
	"docs/dns",
}

// TestDNSCarriesNoPrivateAddresses walks the DNS package and its docs and
// refuses any RFC 1918 IPv4 literal: a deployment's real forwarders and
// name servers come from its platform configuration, not from a default.
func TestDNSCarriesNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	var findings []string
	files := 0
	for _, tree := range dnsAddressTrees {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(tree)), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files++
			findings = append(findings, privateAddressFindings(filepath.ToSlash(rel), string(data))...)
			return nil
		})
		require.NoError(t, err, "walk %s", tree)
	}
	require.NotZero(t, files, "the walk read no DNS files")
	require.Empty(t, findings, "DNS defaults, fixtures and docs must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}
