package arch

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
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

// dnsPrivateAddressFile holds dnsPrivateAddressDecl, the one private address
// the DNS tree keeps: Register's zone rule is about RFC 1918 membership, so no
// documentation address can test it.
const (
	dnsPrivateAddressFile = "pkg/dns/service_test.go"
	dnsPrivateAddressDecl = "var rfc1918TestAddr = net.IPv4(10, 0, 0, 1).String()"
)

// TestDNSCarriesNoPrivateAddresses walks the DNS package and its docs and
// refuses any RFC 1918 IPv4 address but dnsPrivateAddressDecl: a deployment's
// real forwarders and name servers come from its platform configuration, not
// from a default.
func TestDNSCarriesNoPrivateAddresses(t *testing.T) {
	t.Parallel()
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
			name, text := filepath.ToSlash(rel), string(data)
			if name == dnsPrivateAddressFile {
				require.Equal(t, 1, strings.Count(text, dnsPrivateAddressDecl), "%s must declare its exempt address once: %s", name, dnsPrivateAddressDecl)
				text = strings.Replace(text, dnsPrivateAddressDecl, "", 1)
			}
			findings = append(findings, privateAddressFindings(name, text)...)
			return nil
		})
		require.NoError(t, err, "walk %s", tree)
	}
	require.NotZero(t, files, "the walk read no DNS files")
	require.Empty(t, findings, "DNS defaults, fixtures and docs must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}
