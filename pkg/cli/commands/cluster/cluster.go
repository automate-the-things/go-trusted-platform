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

// Package cluster provides the CLI commands that read the cluster: its status
// and its nodes.
package cluster

import (
	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// NewCommand creates the cluster root command
func NewCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Show the cluster's status and nodes",
		Long: `Show the status and the nodes of the cluster this node belongs to.

Both commands only read. A node founds or joins a cluster by its
configuration at start.

Examples:
  # Show cluster status
  platformctl cluster status

  # Show cluster status as JSON
  platformctl cluster status -o json

  # List all cluster nodes
  platformctl cluster nodes

  # List nodes as table
  platformctl cluster nodes -o table`,
	}

	// Add subcommands
	cmd.AddCommand(NewStatusCommand(getFlags))
	cmd.AddCommand(NewNodesCommand(getFlags))

	return cmd
}
