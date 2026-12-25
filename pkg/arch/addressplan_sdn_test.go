package arch

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// sdnFixturePackages are the SDN data-plane packages whose test fixtures
// must use the documentation (RFC 5737), benchmark (RFC 2544) and IPv6
// documentation (RFC 3849) ranges. Every *_test.go file in each directory
// is walked, so a new test file is covered at once.
var sdnFixturePackages = []string{
	"pkg/sdn/arp",
	"pkg/sdn/openflow",
	"pkg/sdn/overlay",
	"pkg/sdn/ovs",
	"pkg/sdn/tunnel",
}

// sdnFixtureExemptions names the test files allowed to keep an RFC 1918
// address, each with the reason: only a test whose subject is private-range
// behaviour or the platform's reference address plan.
var sdnFixtureExemptions = map[string]string{}

// sdnFixtureFindings returns the private-address findings, dotted quads and
// numeric octets alike, in the test files of dir (relative to root), and the
// names of the test files it read.
func sdnFixtureFindings(t *testing.T, root, dir string) (findings, files []string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
	require.NoError(t, err, "SDN fixture package %s is missing", dir)
	var names, sources []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		name := dir + "/" + e.Name()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		require.NoError(t, err)
		names, sources = append(names, name), append(sources, string(data))
	}
	for i, name := range names {
		if !strings.HasSuffix(name, "_test.go") {
			continue
		}
		files = append(files, name)
		findings = append(findings, privateAddressFindings(name, sources[i])...)
		// A fixture may take an octet from a constant of any file beside it.
		siblings := slices.Delete(slices.Clone(sources), i, i+1)
		octets, err := octetAddressFindings(name, sources[i], siblings...)
		require.NoError(t, err)
		findings = append(findings, octets...)
	}
	return findings, files
}

// checkSDNFixtures scans the test files of dirs (relative to root). It returns
// the private-address findings outside the exempt files, and the exemptions
// that no longer apply.
func checkSDNFixtures(t *testing.T, root string, dirs []string, exemptions map[string]string) (findings, stale []string) {
	t.Helper()
	exemptFound := map[string]bool{}
	exemptHits := map[string]bool{}
	for _, dir := range dirs {
		got, files := sdnFixtureFindings(t, root, dir)
		require.NotEmpty(t, files, "SDN fixture package %s has no test file", dir)
		for _, f := range files {
			if _, ok := exemptions[f]; ok {
				exemptFound[f] = true
			}
		}
		for _, f := range got {
			file, _, _ := strings.Cut(f, ":")
			if _, ok := exemptions[file]; ok {
				exemptHits[file] = true
				continue
			}
			findings = append(findings, f)
		}
	}
	for f := range exemptions {
		if !exemptFound[f] {
			stale = append(stale, f+": exempt but absent")
		} else if !exemptHits[f] {
			stale = append(stale, f+": exempt but has no private address left")
		}
	}
	sort.Strings(stale)
	return findings, stale
}

func TestSDNFixturesCarryNoPrivateAddresses(t *testing.T) {
	findings, stale := checkSDNFixtures(t, repoRoot(t), sdnFixturePackages, sdnFixtureExemptions)
	require.Empty(t, stale, "drop SDN fixture exemptions that no longer apply")
	require.Empty(t, findings, "SDN test fixtures must use RFC 5737, RFC 2544 or RFC 3849 addresses, not RFC 1918")
}

// TestSDNFixtureGuardFlagsOctetsAndStaleExemptions pins the guard itself: an
// address built from octets is a finding, it keeps its file's exemption alive,
// and an exemption without a private address or without a file is stale.
func TestSDNFixtureGuardFlagsOctetsAndStaleExemptions(t *testing.T) {
	root := t.TempDir()
	const dir = "pkg/fixture"
	require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o750))
	dotted := privateRanges[0].Addr().String()
	for name, src := range map[string]string{
		"call_test.go":   "package x\n\nvar ip = net.IPv4(10, 4, 200, 1)\n",
		"array_test.go":  "package x\n\nvar ip = netip.AddrFrom4([4]byte{172, 16, byte(n >> 8), byte(n)})\n",
		"dotted_test.go": "package x\n\nvar ip = \"" + dotted + "\"\n",
		"clean_test.go":  "package x\n\nvar ip = net.IPv4(192, 0, 2, 1)\n",
		"named_test.go":  "package x\n\nvar ip = net.IPv4(prefix, 0, 0, 1)\n",
		"prod.go":        "package x\n\nconst prefix = 10\n\nvar ip = net.IPv4(10, 4, 200, 1)\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(root, filepath.FromSlash(dir), name), []byte(src), 0o600))
	}

	findings, stale := checkSDNFixtures(t, root, []string{dir}, nil)
	require.Empty(t, stale)
	require.Equal(t, []string{
		dir + "/array_test.go:3: octets 172, 16, byte(n >> 8), byte(n)",
		dir + "/call_test.go:3: net.IPv4(10, 4, ...)",
		dir + "/call_test.go:3: octets 10, 4, 200, 1",
		dir + "/dotted_test.go:3: " + dotted,
		dir + "/named_test.go:3: octets prefix, 0, 0, 1",
	}, findings)

	findings, stale = checkSDNFixtures(t, root, []string{dir}, map[string]string{
		dir + "/array_test.go":  "octets keep the exemption",
		dir + "/call_test.go":   "octets keep the exemption",
		dir + "/dotted_test.go": "a dotted quad keeps the exemption",
		dir + "/named_test.go":  "octets keep the exemption",
		dir + "/clean_test.go":  "nothing private left",
		dir + "/gone_test.go":   "no such file",
	})
	require.Empty(t, findings)
	require.Equal(t, []string{
		dir + "/clean_test.go: exempt but has no private address left",
		dir + "/gone_test.go: exempt but absent",
	}, stale)
}
