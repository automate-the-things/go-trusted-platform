package arch

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// sdkGoAddressDirs are the sdk/go packages whose test fixtures must take
// their example addresses from the documentation ranges (RFC 5737, RFC 2544,
// RFC 3849). Only the *_test.go files directly in each directory are walked.
var sdkGoAddressDirs = []string{
	"sdk/go/services/bmc",
	"sdk/go/services/gate",
	"sdk/go/services/provision",
	"sdk/go/services/sdn",
	"sdk/go/transport/mcp",
	"sdk/go/transport/quic",
	"sdk/go/transport/quicnet",
	"sdk/go/transport/rest",
	"sdk/go/wire/quicwire",
}

// sdkGoAddressExempt names the test files that keep a private address
// because production code treats private addresses differently, each with
// the code line that does. It is empty: no fixture needs one.
var sdkGoAddressExempt = map[string]string{}

// sdkGoAddressFindings walks dir's *_test.go files below root and returns
// their private address findings, keyed by slash-separated repo path.
func sdkGoAddressFindings(t *testing.T, root, dir string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	base := filepath.Join(root, filepath.FromSlash(dir))
	err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != base {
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
		name := dir + "/" + d.Name()
		if f := privateAddressFindings(name, string(data)); len(f) > 0 {
			out[name] = f
		}
		return nil
	})
	require.NoError(t, err, dir)
	return out
}

// TestSDKGoFixturesCarryNoPrivateAddresses requires the sdk/go test fixtures
// to carry no RFC 1918 address: the repository is public. An exempt file
// must still exist and still carry a finding, so an exemption never outlives
// its reason.
func TestSDKGoFixturesCarryNoPrivateAddresses(t *testing.T) {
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
