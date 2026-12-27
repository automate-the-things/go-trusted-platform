// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package arch

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPlatformImagesCarryTheBinaryOfTheirArchitecture dry-runs the default
// target of the platformd image Makefile: each architecture's binary is
// copied to a name of its own, from the host build and not from a builder
// image (which holds none), and each image build is passed the binary of the
// platform it builds.
func TestPlatformImagesCarryTheBinaryOfTheirArchitecture(t *testing.T) {
	cmd := exec.Command("make", "-n", "--no-print-directory", "default", "PLATFORMD=platformd",
		"BINARY_AMD64=host/amd64", "BINARY_ARM64=host/arm64")
	cmd.Dir = filepath.Join(repoRoot(t), "build", "docker", "trusted-platform")
	cmd.Env = makeEnv()
	raw, err := cmd.CombinedOutput()
	require.NoError(t, err, "make -n default: %s", raw)
	out := strings.ReplaceAll(string(raw), "\\\n", " ")

	require.NotContains(t, out, "builder-alpine")
	require.Contains(t, out, "cp host/amd64 platformd-amd64")
	require.Contains(t, out, "cp host/arm64 platformd-arm64")

	builds := regexp.MustCompile(`--platform=linux/(\w+)\s+--build-arg PLATFORMD=(\S+)`).FindAllStringSubmatch(out, -1)
	require.Len(t, builds, 4)
	for _, build := range builds {
		require.Equal(t, "platformd-"+build[1], build[2])
	}
}
