package arch

import (
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// sdkGoAddressDirs are the sdk/go trees whose test fixtures must take their
// example addresses from the documentation ranges (RFC 5737, RFC 2544,
// RFC 3849). Every *_test.go file at any depth below them is read, so a new
// package is covered without an entry here.
var sdkGoAddressDirs = []string{
	"sdk/go/services",
	"sdk/go/transport",
	"sdk/go/wire",
}

// sdkGoAddressExempt names the test files that keep a private address
// because production code treats private addresses differently, each with
// the code line that does. It is empty: no fixture needs one.
var sdkGoAddressExempt = map[string]string{}

// sdkGoAddressFindings walks the *_test.go files at any depth below dir, a
// slash-separated path below root, and returns their private address findings,
// keyed by slash-separated repo path. A dir with no test file fails the test.
func sdkGoAddressFindings(t *testing.T, root, dir string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	files := 0
	err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), "_test.go") {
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
		name := filepath.ToSlash(rel)
		if f := privateAddressFindings(name, string(data)); len(f) > 0 {
			out[name] = f
		}
		return nil
	})
	require.NoError(t, err, dir)
	require.NotZero(t, files, "the walk of %s read no test files", dir)
	return out
}

// TestSDKGoAddressFindingsReachEveryPackage pins the walk: a private address
// in any service, transport or wire package, nested ones included, is a
// finding, in either form (#3589).
func TestSDKGoAddressFindingsReachEveryPackage(t *testing.T) {
	root := t.TempDir()
	quad := netip.AddrFrom4([4]byte{10, 1, 2, 3}).String()
	fixtures := map[string]string{
		"sdk/go/services/device/client_test.go":         `const addr = "` + quad + `"`,
		"sdk/go/transport/adapter_test.go":              `const addr = "` + quad + `"`,
		"sdk/go/transport/grpc/adapter_test.go":         "var addr = net.IPv4(192, 168, 1, 2)",
		"sdk/go/transport/internal/nested/deep_test.go": `const addr = "` + quad + `"`,
		"sdk/go/wire/restwire/client_test.go":           "var addr = net.IPv4(10, 0, byte(i>>8), byte(i))",
	}
	for name, data := range fixtures {
		path := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
	}
	found := map[string][]string{}
	for _, dir := range sdkGoAddressDirs {
		for name, f := range sdkGoAddressFindings(t, root, dir) {
			found[name] = f
		}
	}
	require.Len(t, found, len(fixtures))
	for name := range fixtures {
		require.Len(t, found[name], 1, name)
	}
}

// TestSDKGoFixturesCarryNoPrivateAddresses requires the sdk/go test fixtures
// to carry no RFC 1918 address: the repository is public. An exempt file
// must still exist and still carry a finding, so an exemption never outlives
// its reason.
func TestSDKGoFixturesCarryNoPrivateAddresses(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	found := map[string][]string{}
	for _, dir := range sdkGoAddressDirs {
		for name, f := range sdkGoAddressFindings(t, root, dir) {
			found[name] = f
		}
	}
	var findings []string
	for name, f := range found {
		if _, ok := sdkGoAddressExempt[name]; ok {
			continue
		}
		findings = append(findings, f...)
	}
	sort.Strings(findings)
	require.Empty(t, findings, "sdk/go fixtures must use RFC 5737, RFC 2544 or RFC 3849 addresses, not RFC 1918")
	for name, reason := range sdkGoAddressExempt {
		_, err := os.Stat(filepath.Join(root, filepath.FromSlash(name)))
		require.NoError(t, err, "exempt file %s (%s) is gone: drop its exemption", name, reason)
		require.NotEmpty(t, found[name], "exempt file %s (%s) has no private address left: drop its exemption", name, reason)
	}
}
