package arch

import (
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// apiFixturePackages are the API packages whose test files must take their
// example addresses from the documentation ranges (RFC 5737, RFC 2544 or
// RFC 3849), never from RFC 1918: the repository is public.
var apiFixturePackages = []string{
	"pkg/api/rest",
	"pkg/api/quic",
	"pkg/api/mcp",
	"pkg/api/grpc",
}

// apiFixtureExemptions are the test files a later slice converts, each with
// its reason. An exempt file must exist and must still hold a finding, so the
// entry goes as soon as the file is clean.
var apiFixtureExemptions = map[string]string{
	"pkg/api/mcp/dns_tools_test.go":   "other work edits it; converted in a later slice",
	"pkg/api/mcp/mocks_test.go":       "other work edits it; converted in a later slice",
	"pkg/api/grpc/ca_service_test.go": "other work edits it; converted in a later slice",
}

// apiFixtureFindings walks the *_test.go files directly in each API package
// below root and returns the private address findings of the files that are
// not exempt, and the exempt files it saw with their own finding count.
func apiFixtureFindings(t *testing.T, root string) (findings []string, exempt map[string]int) {
	t.Helper()
	exempt = map[string]int{}
	for _, pkg := range apiFixturePackages {
		dir := filepath.Join(root, filepath.FromSlash(pkg))
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != dir {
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
			name := pkg + "/" + d.Name()
			found := privateAddressFindings(name, string(data))
			if _, ok := apiFixtureExemptions[name]; ok {
				exempt[name] = len(found)
				return nil
			}
			findings = append(findings, found...)
			return nil
		})
		require.NoError(t, err, pkg)
	}
	sort.Strings(findings)
	return findings, exempt
}

// TestAPIFixturesCarryNoPrivateAddresses requires the REST, QUIC, MCP and
// gRPC test fixtures to carry no RFC 1918 address (#2350).
func TestAPIFixturesCarryNoPrivateAddresses(t *testing.T) {
	findings, exempt := apiFixtureFindings(t, repoRoot(t))
	require.Empty(t, findings, "API test fixtures must use RFC 5737, RFC 2544 or RFC 3849 addresses, not RFC 1918:\n%s", strings.Join(findings, "\n"))
	for name, reason := range apiFixtureExemptions {
		count, ok := exempt[name]
		require.True(t, ok, "exempt file %s (%s) is gone: drop its entry", name, reason)
		require.NotZero(t, count, "exempt file %s (%s) has no private address left: drop its entry", name, reason)
	}
}

// TestAPIFixtureFindingsSeeAddressesAfterEscapedWhitespace requires the guard
// to report a private address that directly follows an escaped whitespace, with
// the file and line that hold it (#3557).
func TestAPIFixtureFindingsSeeAddressesAfterEscapedWhitespace(t *testing.T) {
	private := netip.AddrFrom4([4]byte{10, 0, 0, 1}).String()
	const name = "pkg/api/rest/peers_test.go"
	for _, escape := range []string{
		`\n`, `\r\n`, `\t`, `\v`, `\f`, `\x0a`, `\x0A`, `\x20`, `\012`, `\040`, `\u000a`, `\U0000000a`,
	} {
		t.Run(escape, func(t *testing.T) {
			root := t.TempDir()
			for _, pkg := range apiFixturePackages {
				require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.FromSlash(pkg)), 0o750))
			}
			write := func(addr string) {
				source := "package rest\n\nconst peers = \"peers" + escape + addr + escape + "end\"\n"
				require.NoError(t, os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(source), 0o600))
			}

			write(private)
			findings, exempt := apiFixtureFindings(t, root)
			require.Equal(t, []string{name + ":3: " + private}, findings)
			require.Empty(t, exempt)

			write("192.0.2.1")
			findings, _ = apiFixtureFindings(t, root)
			require.Empty(t, findings)
		})
	}
}
