package arch

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// exampleAddressDirs are the trees of runnable examples and container builds
// (compose networks, proxy upstreams) whose literal addresses must come from
// the RFC 5737 documentation ranges or the RFC 2544 benchmark range, never
// from RFC 1918 (#2350 row 2). The server examples' DNS forwarders and
// records are the exception: a documentation address never answers, so they
// carry no literal address at all (pkg/app
// TestExampleConfigsServeNoDocumentationDNSAddresses, #3250). A deployment's
// own addresses are inputs (environment, PLATFORM_CONFIG_DIR), not example
// text.
var exampleAddressDirs = []string{"examples/", "build/docker/"}

// exampleAddressFiles returns the files of the repository under the
// exampleAddressDirs.
func exampleAddressFiles(t *testing.T, root string) []string {
	t.Helper()
	all, err := vethTreeFiles(root)
	require.NoError(t, err)
	var files []string
	for _, rel := range all {
		rel = filepath.ToSlash(rel)
		for _, dir := range exampleAddressDirs {
			if strings.HasPrefix(rel, dir) {
				files = append(files, rel)
				break
			}
		}
	}
	return files
}

// TestExamplesAndDockerBuildsCarryNoPrivateAddresses requires every text file
// under examples/ and build/docker/ to carry no RFC 1918 address: the
// repository is public, and an address from a real network is an internal
// value.
func TestExamplesAndDockerBuildsCarryNoPrivateAddresses(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	files := exampleAddressFiles(t, root)
	for _, dir := range exampleAddressDirs {
		found := false
		for _, rel := range files {
			if strings.HasPrefix(rel, dir) {
				found = true
				break
			}
		}
		require.True(t, found, "the example address guard found no file under %s", dir)
	}

	var findings []string
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if os.IsNotExist(err) {
			continue // deleted in the working tree, still in the index
		}
		require.NoError(t, err, rel)
		if bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		findings = append(findings, privateAddressFindings(rel, string(data))...)
	}
	require.Empty(t, findings, "examples and docker builds must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}

// TestExampleAddressFilesCoverTheComposeExamples pins the guard's reach: the
// compose example, the devcontainer network, the proxy config and the dev
// server example are among the files it scans.
func TestExampleAddressFilesCoverTheComposeExamples(t *testing.T) {
	files := exampleAddressFiles(t, repoRoot(t))
	for _, want := range []string{
		"examples/docker/localhost/docker-compose.yml",
		"examples/dev.example.com/server/config.yaml",
		"build/docker/devcontainer/docker-compose.yml",
		"build/docker/trusted-platform/nginx-proxy.conf",
	} {
		require.Contains(t, files, want)
	}
}
