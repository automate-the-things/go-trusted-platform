package arch

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// ipxeRefusalSubject is one private address a pkg/ipxe test names because
// the refusal of a private address is what it proves. It exempts one line
// only: the line in file that names addr and carries marker.
type ipxeRefusalSubject struct {
	file, addr, marker string
}

// ipxeRefusalSubjects are the marked refusal cases: the HTTP proxy refuses an
// RFC 1918 destination. They are not part of any address plan, and any other
// use of the address in the same file is still a finding.
var ipxeRefusalSubjects = []ipxeRefusalSubject{
	{file: "pkg/ipxe/http_server_test.go", addr: "10.0.0.1", marker: "// RFC 1918: the proxy refuses a private destination"},
}

// ipxeFindings returns the private-address findings of one pkg/ipxe file
// less the marked refusal cases: each subject exempts the first marked line
// naming its address, once.
func ipxeFindings(name, data string, subjects []ipxeRefusalSubject) []string {
	lines := strings.Split(data, "\n")
	used := make([]bool, len(subjects))
	var findings []string
	for _, finding := range privateAddressFindings(name, data) {
		parts := strings.SplitN(strings.TrimPrefix(finding, name+":"), ": ", 2)
		lineNo, err := strconv.Atoi(parts[0])
		exempt := false
		for i, subject := range subjects {
			if err != nil || len(parts) != 2 || used[i] || subject.file != name || subject.addr != parts[1] {
				continue
			}
			if lineNo >= 1 && lineNo <= len(lines) && strings.Contains(lines[lineNo-1], subject.marker) {
				used[i] = true
				exempt = true
				break
			}
		}
		if !exempt {
			findings = append(findings, finding)
		}
	}
	return findings
}

// TestIPXECarriesNoPrivateAddresses keeps the PXE server's code, fixtures
// and comments on the RFC 5737 documentation ranges or the RFC 2544
// benchmark range: the repository is public, and a deployment's real
// address plan comes from its platform configuration (#2350 row 2).
func TestIPXECarriesNoPrivateAddresses(t *testing.T) {
	t.Parallel()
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
		findings = append(findings, ipxeFindings(name, string(data), ipxeRefusalSubjects)...)
	}
	require.NotZero(t, scanned, "pkg/ipxe has no Go files to scan")
	require.Empty(t, findings, "pkg/ipxe code, fixtures and comments must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}

// TestIPXEFindings_ExemptsOnlyTheMarkedRefusal proves the refusal exemption is
// scoped: an unmarked use of the address, a second marked use, the address in
// another file and another private address are all still reported.
func TestIPXEFindings_ExemptsOnlyTheMarkedRefusal(t *testing.T) {
	const name = "pkg/ipxe/http_server_test.go"
	subjects := []ipxeRefusalSubject{{file: name, addr: "10.0.0.1", marker: "// refused"}}

	marked := "{\"10.0.0.1\", true}, // refused\n"
	require.Empty(t, ipxeFindings(name, marked, subjects), "the marked refusal case is exempt")

	unmarked := marked + "bootURL := \"http://10.0.0.1/boot.ipxe\"\n"
	require.Equal(t, []string{name + ":2: 10.0.0.1"}, ipxeFindings(name, unmarked, subjects),
		"an unmarked second occurrence is reported")

	twice := marked + marked
	require.Equal(t, []string{name + ":2: 10.0.0.1"}, ipxeFindings(name, twice, subjects),
		"the exemption covers one marked line, not a second")

	other := "pkg/ipxe/server_test.go"
	require.Equal(t, []string{other + ":1: 10.0.0.1"}, ipxeFindings(other, marked, subjects),
		"the exemption is scoped to its file")

	another := "{\"10.0.0.2\", true}, // refused\n"
	require.Equal(t, []string{name + ":1: 10.0.0.2"}, ipxeFindings(name, another, subjects),
		"the exemption is scoped to its address")
}
