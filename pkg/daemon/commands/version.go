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
	"fmt"
	"io"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/spf13/cobra"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Prints the daemon version",
	Long:  `Displays platformd build and version details.`,
	Run: func(cmd *cobra.Command, args []string) {
		printVersion(cmd.OutOrStdout(), app.BuildTags())
	},
}

// printVersion writes the build stamps and, on the last line, the build tags
// or "none".
func printVersion(w io.Writer, tags []string) {
	tagSet := "none"
	if len(tags) > 0 {
		tagSet = strings.Join(tags, " ")
	}
	// A failed write to stdout leaves nothing to report it on.
	_, _ = fmt.Fprintf(w,
		"Name:\t\t\t%s (daemon)\nVersion:\t\t%s\nRepository:\t\t%s\nPackage:\t\t%s\n"+
			"Git Tag:\t\t%s\nGit Hash:\t\t%s\nBuild Date:\t\t%s\nBuild Tags:\t\t%s\n",
		app.Name, app.Version, app.Repository, app.Package, app.GitTag, app.GitHash, app.BuildDate, tagSet)
}
