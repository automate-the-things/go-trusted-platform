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

// Package commandtree hands the platformctl root command to the public
// surface guard tests of pkg/cli/commands/surface without making it part of
// the API of pkg/cli/commands: an internal package is importable only from
// inside pkg/cli/commands.
package commandtree

import "github.com/spf13/cobra"

// Root is the platformctl root command, set by the init of pkg/cli/commands
// once every command group is attached.
var Root *cobra.Command
