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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPlatformDockerfilesDeclareTheBinaryArgInTheStage requires the platformd
// Dockerfiles to declare ARG PLATFORMD between FROM and the COPY that uses it:
// an ARG before FROM is empty inside the stage, --build-arg or not.
func TestPlatformDockerfilesDeclareTheBinaryArgInTheStage(t *testing.T) {
	for _, name := range []string{"Dockerfile-alpine", "Dockerfile-debian"} {
		t.Run(name, func(t *testing.T) {
			text, err := os.ReadFile(filepath.Join(repoRoot(t), "build", "docker", "trusted-platform", name))
			require.NoError(t, err)
			declared, copied := false, false
			for _, line := range strings.Split(string(text), "\n") {
				switch {
				case strings.HasPrefix(line, "FROM "):
					declared = false
				case line == "ARG PLATFORMD" || strings.HasPrefix(line, "ARG PLATFORMD="):
					declared = true
				case strings.HasPrefix(line, "COPY $PLATFORMD "):
					copied = true
					require.True(t, declared, "COPY $PLATFORMD before ARG PLATFORMD in its stage")
				}
			}
			require.True(t, copied, "no COPY $PLATFORMD line")
		})
	}
}
