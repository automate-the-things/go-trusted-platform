// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package bootstrap

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	nbdPackage     = "github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/nbd"
	nbdTestPackage = nbdPackage + "/nbdtest"
)

// nbdBinaries are the commands that reach NBD when built with the nbd tag:
// the client CLI and installer, the boot server, the daemon and the deploy
// agent.
var nbdBinaries = []string{"./cmd/platformctl", "./cmd/pxeboot", "./cmd/platformd", "./cmd/deploy-agent"}

// goList runs `go list` at the module root with GOFLAGS cleared, so only the
// tags given here apply.
func goList(t *testing.T, args ...string) []string {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	modOut, err := exec.Command(gobin, "env", "GOMOD").Output()
	require.NoError(t, err)
	root := filepath.Dir(strings.TrimSpace(string(modOut)))

	cmd := exec.Command(gobin, append([]string{"list"}, args...)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "go list %v: %s", args, out)
	return strings.Fields(string(out))
}

// TestNoNBDImportWithoutTag proves "a client binary that does not use NBD
// omits it" (#2608): built without the nbd tag, no command depends on the
// NBD package, whose only untagged file is its doc.go; pkg/iso and pkg/ipxe
// never import it, tag or not. Built with the tag, the commands reach it,
// which shows the check can fail.
func TestNoNBDImportWithoutTag(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list over the command graphs")
	}
	core := "iam rest quic mcp cluster gms_pure_go opa"
	for _, tags := range []string{"", core} {
		deps := goList(t, append([]string{"-deps", "-tags", tags}, nbdBinaries...)...)
		assert.NotContains(t, deps, nbdPackage, "tags %q", tags)
		assert.NotContains(t, deps, nbdTestPackage, "tags %q", tags)
	}

	assert.Equal(t, []string{"[doc.go]"}, goList(t, "-f", "{{.GoFiles}}", "./pkg/bootstrap/nbd"),
		"without the tag the NBD package is its package comment alone")

	// pkg/iso reaches NBD through pkg/installer when the tag is set; it must
	// never import the package itself.
	for _, tags := range []string{"", core + " nbd"} {
		imports := goList(t, "-tags", tags, "-f", `{{join .Imports " "}} {{join .TestImports " "}}`, "./pkg/iso", "./pkg/ipxe/...")
		assert.NotContains(t, imports, nbdPackage, "pkg/iso and pkg/ipxe with tags %q", tags)
		assert.NotContains(t, imports, nbdTestPackage, "pkg/iso and pkg/ipxe with tags %q", tags)
	}

	for _, binary := range nbdBinaries {
		assert.Contains(t, goList(t, "-deps", "-tags", core+" nbd", binary), nbdPackage,
			"%s reaches NBD with the tag", binary)
	}
}
