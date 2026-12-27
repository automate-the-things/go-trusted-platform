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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The integration image carries no npm (#3089). "Publish the integration
// image [main]" scans that image with `trivy image` before it pushes it, and
// npm's own bundled modules (tar, brace-expansion, undici) failed the scan on
// every merge to main. Since the web console moved to trusted-platform-console
// (#3124) the image carries no Node at all; these checks keep it that way.

// dockerfileInstructions returns the instructions of the Dockerfile stage
// named stage, comments dropped and continuation lines joined.
func dockerfileInstructions(t *testing.T, rel, stage string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	require.NoError(t, err)
	fromRe := regexp.MustCompile(`(?i)^FROM\s+\S+(\s+AS\s+(\S+))?\s*$`)
	var out []string
	in, found := false, false
	cur := ""
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if cur == "" && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if strings.HasSuffix(trimmed, "\\") {
			cur += strings.TrimSuffix(trimmed, "\\") + " "
			continue
		}
		instr := cur + trimmed
		cur = ""
		if m := fromRe.FindStringSubmatch(instr); m != nil {
			in = strings.EqualFold(m[2], stage)
			found = found || in
			continue
		}
		if in {
			out = append(out, instr)
		}
	}
	require.True(t, found, "%s has no stage %q", rel, stage)
	return out
}

func TestIntegrationImageCarriesNoPackageManager(t *testing.T) {
	const dockerfile = "build/docker/devcontainer/Dockerfile"
	instrs := dockerfileInstructions(t, dockerfile, "integration")

	// The web console moved to trusted-platform-console (#3124): the
	// integration stage takes nothing from a Node stage and installs neither
	// Node nor a package manager.
	installRe := regexp.MustCompile(`apt-get install[^&;]*\b(nodejs|npm|yarnpkg)\b`)
	for _, in := range instrs {
		require.NotContains(t, in, "--from=web-deps", "the integration stage copies from a Node stage (#3124)")
		require.NotRegexp(t, installRe, in, "the integration stage installs a Node package manager from Debian (#3089)")
		require.NotContains(t, in, "nodejs.org/dist", "the integration stage downloads a Node release, which bundles npm (#3089)")
	}
}
