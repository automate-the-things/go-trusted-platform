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

	"github.com/spf13/cobra"
)

// Build metadata injected via -ldflags (see the Makefile LDFLAGS block).
// gatewayd carries its own version variables instead of linking pkg/app:
// pkg/app is the platformd composition root and pulls the entire daemon
// dependency graph into any binary that imports it (enforced by
// pkg/arch/gatewayguard_test.go).
var (
	// Name is the product name.
	Name = "trusted-platform"
	// Version is the semantic build version.
	Version = "dev"
	// Repository is the source repository URL.
	Repository = ""
	// Package is the Go module path.
	Package = "github.com/jeremyhahn/go-trusted-platform"
	// GitTag is the tag the binary was built from.
	GitTag = ""
	// GitHash is the commit hash the binary was built from.
	GitHash = ""
	// BuildDate is the commit's time in UTC (RFC 3339): every stamp is a
	// function of the commit alone (reproducible-builds), so none names the
	// build user, the checkout's branch or the clock.
	BuildDate = ""
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Prints the daemon version",
	Long:  `Displays gatewayd build and version details.`,
	Run: func(cmd *cobra.Command, args []string) {
		// A failed write to stdout leaves nothing to report it on.
		_, _ = fmt.Fprintf(cmd.OutOrStdout(),
			"Name:\t\t\t%s (gatewayd)\nVersion:\t\t%s\nRepository:\t\t%s\nPackage:\t\t%s\n"+
				"Git Tag:\t\t%s\nGit Hash:\t\t%s\nBuild Date:\t\t%s\n",
			Name, Version, Repository, Package, GitTag, GitHash, BuildDate)
	},
}
