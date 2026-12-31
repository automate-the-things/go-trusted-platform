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
	t.Parallel()
	findings, exempt := apiFixtureFindings(t, repoRoot(t))
	require.Empty(t, findings, "API test fixtures must use RFC 5737, RFC 2544 or RFC 3849 addresses, not RFC 1918:\n%s", strings.Join(findings, "\n"))
	for name, reason := range apiFixtureExemptions {
		count, ok := exempt[name]
		require.True(t, ok, "exempt file %s (%s) is gone: drop its entry", name, reason)
		require.NotZero(t, count, "exempt file %s (%s) has no private address left: drop its entry", name, reason)
	}
}

// TestAPIFixtureFindingsSeeAddressesAfterEscapedWhitespace covers an address
// that follows an escaped whitespace in a Go string, in each form Go writes
// one, and the text that only looks like such an escape.
func TestAPIFixtureFindingsSeeAddressesAfterEscapedWhitespace(t *testing.T) {
	t.Parallel()
	addr := netip.AddrFrom4([4]byte{192, 168, 7, 9}).String()
	root := t.TempDir()
	for _, pkg := range apiFixturePackages {
		require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.FromSlash(pkg)), 0o750))
	}
	const name = "pkg/api/rest/escape_test.go"
	scan := func(t *testing.T, before string) []string {
		t.Helper()
		src := "package rest\n\nconst first = \"a\\nb\"\nconst body = \"nameserver" + before + addr + "\\n\"\n"
		require.NoError(t, os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(src), 0o600))
		findings, _ := apiFixtureFindings(t, root)
		return findings
	}

	for _, escape := range []string{
		`\t`, `\n`, `\v`, `\f`, `\r`,
		`\x09`, `\x0a`, `\x0A`, `\x0b`, `\x0c`, `\x0d`, `\x20`,
		`\011`, `\012`, `\013`, `\014`, `\015`, `\040`,
		`\u0009`, `\u000a`, `\u000D`, `\u0020`, `\u0085`, `\u00a0`, `\u2003`, `\u2028`, `\u3000`,
		`\U0000000a`, `\U00000020`, `\U00002003`,
		`\r\n`, `\\\n`, `\"\t`,
	} {
		t.Run(escape, func(t *testing.T) {
			require.Equal(t, []string{name + ":4: " + addr}, scan(t, escape))
		})
	}
	for _, text := range []string{`\\n`, `\\t`, `\\x20`, `\\040`, `\\u0020`, `\\\\n`, `n`} {
		t.Run("not an escape "+text, func(t *testing.T) {
			require.Empty(t, scan(t, text))
		})
	}

	// Prose is scanned as it is: a backslash there escapes nothing.
	require.Empty(t, privateAddressFindings("x.md", `C:\n`+addr))
}
