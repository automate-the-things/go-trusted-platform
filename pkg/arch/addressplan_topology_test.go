package arch

import (
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// sdnTopologyAddressPaths are the SDN container topology, its setup script
// and the mock BGP tests. Each is a file or a directory whose regular files
// are all read, whatever their extension (#2350).
var sdnTopologyAddressPaths = []string{
	"test/integration/sdn/setup.sh",
	"test/integration/sdn/topology",
	"test/integration/sdn/mock_bgp",
}

// TestSDNTopologyFilesCarryNoPrivateAddresses requires the SDN topology
// files to carry no RFC 1918 address: the repository is public, and the
// topology uses RFC 5737 or 198.18/15 networks.
func TestSDNTopologyFilesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	var findings []string
	for _, rel := range sdnTopologyAddressPaths {
		top := filepath.Join(root, filepath.FromSlash(rel))
		_, err := os.Stat(top)
		require.NoError(t, err, "%s is missing", rel)
		err = filepath.WalkDir(top, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !d.Type().IsRegular() {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			name, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			findings = append(findings, privateAddressFindings(filepath.ToSlash(name), string(data))...)
			return nil
		})
		require.NoError(t, err, rel)
	}
	require.Empty(t, findings, "SDN topology files must use RFC 5737 or 198.18/15 addresses, not RFC 1918")
}

// sdnTopologySubnetFiles are the files that declare the Docker networks of
// the SDN container topology.
var sdnTopologySubnetFiles = []string{
	"test/integration/sdn/setup.sh",
	"test/integration/sdn/topology/docker-compose.tmpl",
	"test/integration/sdn/topology/presets.go",
}

// composeRoots are the trees that hold the repository's compose files.
var composeRoots = []string{"build", "configs", "examples", "test"}

// subnetDecl matches an IPv4 subnet in a compose file or a topology preset.
var subnetDecl = regexp.MustCompile(`(?:subnet:\s*["']?|SetSubnet\(")([0-9.]+/[0-9]+)`)

// declaredSubnets returns the distinct subnets the file at rel declares.
func declaredSubnets(t *testing.T, root, rel string) []netip.Prefix {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	require.NoError(t, err)
	seen := make(map[netip.Prefix]bool)
	var subnets []netip.Prefix
	for _, match := range subnetDecl.FindAllStringSubmatch(string(data), -1) {
		subnet, err := netip.ParsePrefix(match[1])
		require.NoError(t, err, rel)
		if !seen[subnet] {
			seen[subnet] = true
			subnets = append(subnets, subnet)
		}
	}
	return subnets
}

// composeFiles returns the repository's compose files, relative to root.
func composeFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, tree := range composeRoots {
		err := filepath.WalkDir(filepath.Join(root, tree), func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			ext := filepath.Ext(path)
			if !d.Type().IsRegular() || (ext != ".yml" && ext != ".yaml") || !strings.Contains(d.Name(), "compose") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(rel))
			return nil
		})
		require.NoError(t, err, tree)
	}
	return files
}

// TestSDNTopologySubnetsOverlapNoComposeNetwork requires every SDN topology
// network to be disjoint from the networks of the repository's compose files:
// Docker refuses a bridge network that overlaps an existing one, so an
// overlap stops the topology on a host that runs the reference cluster
// (#3591).
func TestSDNTopologySubnetsOverlapNoComposeNetwork(t *testing.T) {
	root := repoRoot(t)
	const cluster = "configs/platform/cluster/docker-compose.yaml"
	composes := composeFiles(t, root)
	require.Contains(t, composes, cluster)
	require.NotEmpty(t, declaredSubnets(t, root, cluster))

	for _, topology := range sdnTopologySubnetFiles {
		subnets := declaredSubnets(t, root, topology)
		require.NotEmpty(t, subnets, "%s declares no subnet", topology)
		for _, compose := range composes {
			for _, used := range declaredSubnets(t, root, compose) {
				for _, subnet := range subnets {
					require.False(t, subnet.Overlaps(used), "%s: %s overlaps %s of %s", topology, subnet, used, compose)
				}
			}
		}
	}
}

// TestSDNTopologySubnetsAgree requires the setup script to declare the same
// networks as the topology presets, and the template to declare only those.
func TestSDNTopologySubnetsAgree(t *testing.T) {
	root := repoRoot(t)
	presets := declaredSubnets(t, root, "test/integration/sdn/topology/presets.go")
	require.ElementsMatch(t, presets, declaredSubnets(t, root, "test/integration/sdn/setup.sh"))
	require.Subset(t, presets, declaredSubnets(t, root, "test/integration/sdn/topology/docker-compose.tmpl"))
}
