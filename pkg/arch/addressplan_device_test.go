package arch

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// deviceProfileAddressDir is the device profile web service: its default
// admitted profile and every fixture of the package name example addresses
// only (#2350 row 2).
const deviceProfileAddressDir = "pkg/webservice/v1/device"

// installerExampleAddressFiles are the installer files whose addresses are
// examples, not values netplan derives from the shipped templates: the bond
// rendering tests and the field comments of the installer config types.
var installerExampleAddressFiles = []string{
	"pkg/installer/alpine_bond_vlan_test.go",
	"pkg/installer/types.go",
}

// TestDeviceProfileAndInstallerExamplesCarryNoPrivateAddresses requires the
// device profile service (source and tests) and the installer's example
// addresses to come from the RFC 5737 or RFC 2544 ranges, never RFC 1918.
func TestDeviceProfileAndInstallerExamplesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	files := append([]string(nil), installerExampleAddressFiles...)
	err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(deviceProfileAddressDir)), func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	require.NoError(t, err, "walk %s", deviceProfileAddressDir)
	require.Greater(t, len(files), len(installerExampleAddressFiles), "%s holds no Go file", deviceProfileAddressDir)

	var findings []string
	for _, name := range files {
		data, readErr := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		require.NoError(t, readErr)
		findings = append(findings, privateAddressFindings(name, string(data))...)
	}
	require.Empty(t, findings, "device profile and installer example addresses must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}
