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

// webInstallAddressDirs are the install, boot, provisioning and web service
// packages whose test files must take their example addresses from the
// documentation ranges. Only the test files directly in each directory are
// scanned; a subpackage is scanned only when it is listed itself.
var webInstallAddressDirs = []string{
	"pkg/initrd",
	"pkg/installer",
	"pkg/ipxe",
	"pkg/iso",
	"pkg/provisioning",
	"pkg/provisioning/baremetal",
	"pkg/webservice",
	"pkg/webservice/v1",
	"pkg/webservice/v1/bmc",
	"pkg/webservice/v1/rest/ca",
	"pkg/webservice/v1/rest/gateway",
	"pkg/webservice/v1/rest/iam",
	"pkg/webservice/v1/rest/overlay",
	"pkg/webservice/v1/rest/proxy",
	"pkg/webservice/v1/rest/pxe",
	"pkg/webservice/v1/rest/sdn",
	"pkg/webservice/v1/router",
}

// netplanBaseReason exempts a test whose addresses come from a netplan
// plan: the plan derives every zone subnet from an IPv4 /8 base
// (pkg/sdn/netplan/number.go:84 DefaultBase 10.0.0.0/8, and validateBase at
// pkg/sdn/netplan/number.go:227 refuses anything but a /8), and no
// documentation or benchmark range is a /8.
const netplanBaseReason = "netplan derives zone subnets from an IPv4 /8 base (pkg/sdn/netplan/number.go:227); no documentation range is a /8"

// webInstallAddressExempt are the test files that still carry private
// addresses, each with the reason. An entry must name a file that exists
// and still has a finding, so it is removed when its file is fixed.
var webInstallAddressExempt = map[string]string{
	"pkg/webservice/v1/rest/iam/coverage_964_test.go":         "edited by an open pull request; fixed in a later slice of #2350",
	"pkg/webservice/v1/rest/iam/handlers_test.go":             "edited by an open pull request; fixed in a later slice of #2350",
	"pkg/webservice/v1/rest/iam/permission_check_sdk_test.go": "edited by an open pull request; fixed in a later slice of #2350",
	"pkg/webservice/v1/router_authz_test.go":                  "edited by an open pull request; fixed in a later slice of #2350",
	"pkg/installer/network_role_test.go":                      netplanBaseReason,
}

// webInstallTestFiles walks each directory and returns the repository
// relative names of the *_test.go files directly in it, sorted.
func webInstallTestFiles(t *testing.T, root string, dirs []string) []string {
	t.Helper()
	var names []string
	for _, dir := range dirs {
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
			if strings.HasSuffix(d.Name(), "_test.go") {
				names = append(names, dir+"/"+d.Name())
			}
			return nil
		})
		require.NoError(t, err, dir)
	}
	sort.Strings(names)
	return names
}

// webInstallFindings returns the findings of every scanned file that is not
// exempt, plus one finding for each exemption whose file is absent or no
// longer carries a private address.
func webInstallFindings(files []string, read func(string) (string, error), exempt map[string]string) []string {
	var findings []string
	seen := make(map[string]bool, len(files))
	for _, name := range files {
		seen[name] = true
		data, err := read(name)
		if err != nil {
			findings = append(findings, name+": "+err.Error())
			continue
		}
		var found []string
		if strings.HasPrefix(name, "pkg/ipxe/") {
			found = ipxeFindings(name, data, ipxeRefusalSubjects)
		} else {
			found = privateAddressFindings(name, data)
		}
		if reason, ok := exempt[name]; ok {
			if len(found) == 0 {
				findings = append(findings, name+": exempt ("+reason+") but carries no private address; remove the exemption")
			}
			continue
		}
		findings = append(findings, found...)
	}
	var missing []string
	for name := range exempt {
		if !seen[name] {
			missing = append(missing, name+": exempt but not found; remove the exemption")
		}
	}
	sort.Strings(missing)
	return append(findings, missing...)
}

// TestWebAndInstallFixturesCarryNoPrivateAddresses keeps the install, boot,
// provisioning and web service test fixtures on the RFC 5737 documentation
// ranges or the RFC 2544 benchmark range: the repository is public (#2350).
func TestWebAndInstallFixturesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	files := webInstallTestFiles(t, root, webInstallAddressDirs)
	require.NotEmpty(t, files, "no test files to scan")
	read := func(name string) (string, error) {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		return string(data), err
	}
	findings := webInstallFindings(files, read, webInstallAddressExempt)
	require.Empty(t, findings, "install and web service test fixtures must use RFC 5737 or RFC 2544 addresses, not RFC 1918:\n%s", strings.Join(findings, "\n"))
}

// TestWebInstallFindings_ExemptionsAreChecked proves an exemption hides only
// its own file and fails once its file is gone or clean.
func TestWebInstallFindings_ExemptionsAreChecked(t *testing.T) {
	texts := map[string]string{
		"pkg/a/dirty_test.go":  "addr := \"10.1.2.3\"\n",
		"pkg/a/exempt_test.go": "addr := \"192.168.1.1\"\n",
		"pkg/a/clean_test.go":  "addr := \"192.0.2.1\"\n",
	}
	read := func(name string) (string, error) { return texts[name], nil }
	files := []string{"pkg/a/clean_test.go", "pkg/a/dirty_test.go", "pkg/a/exempt_test.go"}

	require.Equal(t, []string{"pkg/a/dirty_test.go:1: 10.1.2.3"},
		webInstallFindings(files, read, map[string]string{"pkg/a/exempt_test.go": "held"}),
		"an exempt file is skipped, any other is reported")

	got := webInstallFindings(files, read, map[string]string{
		"pkg/a/exempt_test.go": "held",
		"pkg/a/clean_test.go":  "held",
		"pkg/a/gone_test.go":   "held",
	})
	require.Equal(t, []string{
		"pkg/a/clean_test.go: exempt (held) but carries no private address; remove the exemption",
		"pkg/a/dirty_test.go:1: 10.1.2.3",
		"pkg/a/gone_test.go: exempt but not found; remove the exemption",
	}, got, "a clean or absent exempt file is reported")
}
