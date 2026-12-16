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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSDKJSTargetsNameTheMissingNpm pins #3108 (Codex P1 on #3084): the
// devcontainer image carries no npm, so the JavaScript SDK targets run there
// stop before `npm ci` with the reason, and never reach npm or touch
// sdk/javascript.
func TestSDKJSTargetsNameTheMissingNpm(t *testing.T) {
	makeBin, err := exec.LookPath("make")
	require.NoError(t, err)
	// A PATH with make and git but no npm, as in the image.
	bin := t.TempDir()
	require.NoError(t, os.Symlink(makeBin, filepath.Join(bin, "make")))
	if gitBin, err := exec.LookPath("git"); err == nil {
		require.NoError(t, os.Symlink(gitBin, filepath.Join(bin, "git")))
	}
	for _, target := range []string{"test-sdk-js", "lint-sdk-js", "typecheck-sdk-js"} {
		t.Run(target, func(t *testing.T) {
			cmd := exec.Command(makeBin, "-s", "--no-print-directory", target)
			cmd.Dir = repoRoot(t)
			cmd.Env = []string{"PATH=" + bin, "HOME=" + t.TempDir()}
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			require.True(t, errors.As(err, &exitErr), "make %s without npm succeeded:\n%s", target, out)
			require.Contains(t, string(out), "ERROR: "+target+" needs Node.js and npm, which the devcontainer image does not carry: run make "+target+" on the host")
			require.NotContains(t, string(out), "npm: ", "make %s reached npm", target)
		})
	}
}
