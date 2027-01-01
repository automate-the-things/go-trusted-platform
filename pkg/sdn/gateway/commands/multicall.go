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
	"path/filepath"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/process"
)

// MulticallPrefix is the name prefix of the gatewayd multi-call binary
// (docs/gateway/supervisor.md, #2610): run as gatewayd-<process>, through a
// link to the one gatewayd binary, it is `gatewayd service run <process>`,
// so each supervised process shows its own name in ps and in its cgroup.
const MulticallPrefix = "gatewayd-"

// resolveMulticall returns the arguments cobra parses for argv, the
// process's os.Args. A binary named gatewayd-<name> runs
// `service run <name>` followed by argv[1:], or `service cleanup <name>`
// followed by the rest when argv[1] is `cleanup`; any other name parses
// argv[1:] unchanged. A gatewayd-<name> whose name is not a process of the class
// table is refused with ErrUnknownMulticallName.
func resolveMulticall(argv []string) ([]string, error) {
	if len(argv) == 0 {
		return nil, nil
	}
	base := filepath.Base(argv[0])
	name, ok := strings.CutPrefix(base, MulticallPrefix)
	if !ok {
		return argv[1:], nil
	}
	if _, err := process.DefinitionByName(name); err != nil {
		return nil, &ErrUnknownMulticallName{Argv0: argv[0], Name: name, Cause: err}
	}
	verb, rest := serviceRunCmd.Name(), argv[1:]
	if len(rest) > 0 && rest[0] == serviceCleanupCmd.Name() {
		verb, rest = rest[0], rest[1:]
	}
	args := make([]string, 0, len(rest)+3)
	args = append(args, serviceCmd.Name(), verb, name)
	return append(args, rest...), nil
}

// executeArgs runs gatewayd for argv. A refused multi-call name returns
// before the root command runs, so no configuration is read for it.
func executeArgs(argv []string) error {
	args, err := resolveMulticall(argv)
	if err != nil {
		// The refusal is returned either way; a failed stderr write
		// has nowhere better to go.
		_, _ = fmt.Fprintln(rootCmd.ErrOrStderr(), "Error:", err)
		return err
	}
	rootCmd.SetArgs(args)
	return rootCmd.Execute()
}
