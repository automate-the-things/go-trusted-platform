package arch

import (
	"io/fs"
	"os"
	"path/filepath"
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
