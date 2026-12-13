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
// every merge to main, whatever this repository pinned. The image takes the
// node binary and the installed dependency trees from the build-only web-deps
// stage and no package manager; these checks keep it that way.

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

	// What the integration stage may take from web-deps: the node binary, the
	// installed trees, the SDK's dist and the inputs digest. Never npm's tree
	// (/usr/local/lib/node_modules), its bin links or the whole prefix.
	allowed := map[string]bool{
		"/usr/local/bin/node":                     true,
		"/workspace/sdk/javascript/node_modules":  true,
		"/workspace/sdk/javascript/dist":          true,
		"/workspace/${WEB_SRC}/node_modules":      true,
		"/usr/local/share/web-deps/inputs.sha256": true,
	}
	copyRe := regexp.MustCompile(`^COPY\s+--from=(\S+)\s+(.+)$`)
	var fromWebDeps int
	for _, in := range instrs {
		m := copyRe.FindStringSubmatch(in)
		if len(m) < 2 || m[1] != "web-deps" {
			continue
		}
		fromWebDeps++
		args := strings.Fields(m[2])
		require.Len(t, args, 2, "the integration stage copies one path at a time from web-deps: %s", in)
		require.True(t, allowed[args[0]], "the integration stage copies %s from web-deps; only node and the dependency trees may come, never npm (#3089)", args[0])
	}
	require.NotZero(t, fromWebDeps, "the integration stage takes node and the dependency trees from web-deps")

	installRe := regexp.MustCompile(`apt-get install[^&;]*\b(nodejs|npm|yarnpkg)\b`)
	for _, in := range instrs {
		require.NotRegexp(t, installRe, in, "the integration stage installs a Node package manager from Debian (#3089)")
		require.NotContains(t, in, "nodejs.org/dist", "the integration stage downloads a Node release, which bundles npm (#3089)")
	}

	// The stage proves it at build time too: the image build fails when any
	// package manager or npm's tree is present.
	joined := strings.Join(instrs, "\n")
	require.Regexp(t, `for pm in npm npx corepack\b`, joined, "the integration stage checks that no package manager is on PATH")
	require.Contains(t, joined, "test ! -e /usr/local/lib/node_modules", "the integration stage checks that npm's tree is absent")
}
