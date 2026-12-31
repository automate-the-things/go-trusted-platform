package arch

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// platformTemplatesDir is the in-tree platform config root's templates/
// tree: the public default of PLATFORM_CONFIG_DIR (pkg/cli). It carries
// example values only (#2350 row 2): its address plan is environment 18 on
// the 198.0.0.0/8 base, so every derived subnet sits in the RFC 2544 range
// 198.18.0.0/15 and every VLAN in the neutral 1800-1899 block. A deployment's
// own plan comes from its PLATFORM_CONFIG_DIR checkout.
const platformTemplatesDir = "configs/platform/templates/"

// referenceEnvironment matches an `id: 4` line: the environment number of
// the reference deployment, whose VLAN block (400-499) is not neutral.
var referenceEnvironment = regexp.MustCompile(`(?m)^\s*id:\s*4\s*$`)

// platformTemplateFindings returns one finding per RFC 1918 address and per
// reference environment number in data.
func platformTemplateFindings(name, data string) []string {
	findings := privateAddressFindings(name, data)
	for _, loc := range referenceEnvironment.FindAllStringIndex(data, -1) {
		line := strings.Count(data[:loc[0]], "\n") + 1
		findings = append(findings, fmt.Sprintf("%s:%d: environment 4", name, line))
	}
	return findings
}

// TestPlatformTemplatesCarryNoInternalPlan requires every text file under
// configs/platform/templates to carry no RFC 1918 address and no reference
// environment number: the repository is public, and the real plan is an
// input (PLATFORM_CONFIG_DIR).
func TestPlatformTemplatesCarryNoInternalPlan(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	all, err := vethTreeFiles(root)
	require.NoError(t, err)

	var scanned int
	var findings []string
	for _, rel := range all {
		rel = filepath.ToSlash(rel)
		if !strings.HasPrefix(rel, platformTemplatesDir) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if os.IsNotExist(err) {
			continue // deleted in the working tree, still in the index
		}
		require.NoError(t, err, rel)
		if bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		scanned++
		findings = append(findings, platformTemplateFindings(rel, string(data))...)
	}
	require.NotZero(t, scanned, "the platform template guard found no file under %s", platformTemplatesDir)
	require.Empty(t, findings, "platform templates must use the environment-18 example plan (198.18.0.0/16, VLANs 18xx), not RFC 1918 or environment 4")
}

// TestPlatformTemplateFindingsFlagThePlanAndTheEnvironment pins the guard: a
// private base and an environment-4 line are findings; the example plan is
// not.
func TestPlatformTemplateFindingsFlagThePlanAndTheEnvironment(t *testing.T) {
	private := "10" + ".0.0.0"
	bad := "environment:\n  id: 4\n  base: " + private + "/8\n"
	require.Equal(t, []string{"t.yaml:3: " + private, "t.yaml:2: environment 4"}, platformTemplateFindings("t.yaml", bad))

	good := "environment:\n  id: 18\n  base: 198.0.0.0/8\n  addr: 198.18.6.10\n  vlan: 1806\n"
	require.Empty(t, platformTemplateFindings("t.yaml", good))
}
