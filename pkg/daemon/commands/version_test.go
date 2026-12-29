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

package commands

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
)

// versionLabels are the labels of `platformd version`, in the order printed.
var versionLabels = []string{
	"Name:", "Version:", "Repository:", "Package:",
	"Git Tag:", "Git Hash:", "Build Date:", "Build Tags:",
}

// versionLines splits the output of the command into its lines and checks
// that each label is there once, in order, with nothing after the last.
func versionLines(t *testing.T, out string) []string {
	t.Helper()
	require.True(t, strings.HasSuffix(out, "\n"), "the last line has no end: %q", out)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	require.Len(t, lines, len(versionLabels))
	for i, label := range versionLabels {
		assert.True(t, strings.HasPrefix(lines[i], label+"\t"), "line %d is %q, want label %q", i, lines[i], label)
	}
	return lines
}

func TestVersionCommand_PrintsTheTagSet(t *testing.T) {
	var out bytes.Buffer
	printVersion(&out, []string{"pkcs11", "tpm2", "webui"})
	lines := versionLines(t, out.String())
	assert.Equal(t, "Build Tags:\t\tpkcs11 tpm2 webui", lines[len(lines)-1])

	// The command prints the tags of the binary that runs it.
	want := "none"
	if tags := app.BuildTags(); len(tags) > 0 {
		want = strings.Join(tags, " ")
	}
	out.Reset()
	cmd := &cobra.Command{Run: versionCmd.Run}
	cmd.SetOut(&out)
	cmd.Run(cmd, nil)
	lines = versionLines(t, out.String())
	assert.Equal(t, "Build Tags:\t\t"+want, lines[len(lines)-1])
}

func TestVersionCommand_PrintsNoneWithoutTags(t *testing.T) {
	for name, tags := range map[string][]string{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			printVersion(&out, tags)
			lines := versionLines(t, out.String())
			assert.Equal(t, "Build Tags:\t\tnone", lines[len(lines)-1])
		})
	}
}
