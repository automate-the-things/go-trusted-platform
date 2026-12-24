package arch

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// computeAndCommandsFixtureDirs are the packages whose test files must use
// documentation-range addresses (#2350): every *_test.go file directly in
// each directory is read, so a new test file is covered without a list
// edit.
var computeAndCommandsFixtureDirs = []string{
	"pkg/attestation/calleradmission",
	"pkg/attestation/reporting",
	"pkg/attestation/service",
	"pkg/bootstrap",
	"pkg/ca/issuance",
	"pkg/cli/commands/kube",
	"pkg/compute",
	"pkg/compute/aws",
	"pkg/compute/container",
	"pkg/compute/gcp",
	"pkg/compute/network",
	"pkg/daemon/commands",
	"pkg/device/entities",
	"pkg/platform/system",
	"pkg/qemu",
	"pkg/security/validation",
	"pkg/storage/quicbaas",
	"pkg/store/datastore/entities",
	"pkg/util",
}

// computeAndCommandsFixtureExemptions are the test files that keep a
// private address, each with its reason. An exempt file must exist and
// must still carry a private address: one that no longer does leaves the
// map.
var computeAndCommandsFixtureExemptions = map[string]string{
	"pkg/attestation/reporting/node_source_test.go": "an open pull request edits this file; a later slice moves its fixtures",
	"pkg/bootstrap/example_config_test.go":          "it edits and reads back configs/bootstrap/pi-netboot.example.yaml, whose addresses this slice does not change, and the plan base is netplan.DefaultBase (pkg/sdn/netplan/number.go:84), which must be an IPv4 /8",
	"pkg/bootstrap/orchestrator_dryrun_test.go":     "the switch plan's VLAN subnets derive from netplan.DefaultBase (pkg/sdn/netplan/number.go:84), which must be an IPv4 /8",
	"pkg/platform/system/coverage_964_test.go":      "an open pull request edits this file; a later slice moves its fixtures",
	"pkg/util/net_test.go":                          "TestIsPrivateIP checks that util.IsPrivateIP classifies each RFC 1918 block as private, so the private values are what it tests",
}

// TestComputeAndCommandsFixturesCarryNoPrivateAddresses keeps RFC 1918
// addresses out of the compute, daemon command and related test fixtures:
// they use the RFC 5737 documentation ranges or the RFC 2544 benchmark
// range.
func TestComputeAndCommandsFixturesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	var findings []string
	exemptFindings := map[string]int{}
	for _, dir := range computeAndCommandsFixtureDirs {
		abs := filepath.Join(root, filepath.FromSlash(dir))
		err := filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != abs {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			name := dir + "/" + d.Name()
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			found := privateAddressFindings(name, string(data))
			if _, ok := computeAndCommandsFixtureExemptions[name]; ok {
				exemptFindings[name] = len(found)
				return nil
			}
			findings = append(findings, found...)
			return nil
		})
		require.NoError(t, err, dir)
	}
	var stale []string
	for name := range computeAndCommandsFixtureExemptions {
		if n, ok := exemptFindings[name]; !ok {
			stale = append(stale, name+": exempt but absent")
		} else if n == 0 {
			stale = append(stale, name+": exempt but carries no private address")
		}
	}
	sort.Strings(stale)
	require.Empty(t, stale, "drop these files from computeAndCommandsFixtureExemptions")
	require.Empty(t, findings, "compute and command test fixtures must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}
