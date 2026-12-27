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

//go:build !kubernetes

package kube

import "github.com/spf13/cobra"

// Built reports whether the group was compiled in (the `kubernetes` tag).
const Built = false

// NewCommand returns the stub group: `platformctl kube` with any arguments
// fails with ErrNotBuilt.
func NewCommand() *cobra.Command {
	return &cobra.Command{
		Use:                "kube",
		Short:              "Kubernetes assess, import and cluster (not built: needs the kubernetes build tag)",
		Args:               cobra.ArbitraryArgs,
		DisableFlagParsing: true,
		SilenceUsage:       true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return ErrNotBuilt
		},
	}
}
