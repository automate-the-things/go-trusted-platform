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

package container

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

// execOptions holds the options for the exec command
type execOptions struct {
	env     []string
	workdir string
}

// containerExecResult is what a command run in a container answered
type containerExecResult struct {
	ContainerID string `json:"container_id" yaml:"container_id"`
	ExitCode    int    `json:"exit_code" yaml:"exit_code"`
	Stdout      string `json:"stdout" yaml:"stdout"`
	Stderr      string `json:"stderr" yaml:"stderr"`
}

// newExecCommand creates the container exec subcommand
func newExecCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	opts := &execOptions{}

	cmd := &cobra.Command{
		Use:   "exec <container-id> [flags] -- <command> [args...]",
		Short: "Run a command in a container",
		Long: `Run a command in a running container and print what it wrote.

The command follows two dashes, and everything after them is given to it
unchanged. What it wrote to standard output and to standard error is printed to
the same two streams when it has ended, and platformctl exits with the command's
own exit status. No input is sent to the command.

With JSON or YAML output, both texts and the exit status are fields of one
document on standard output; the exit status of platformctl is the same.

Examples:
  # Run a command
  platformctl container exec myapp -- ls -l /srv

  # Set a variable and the working directory
  platformctl container exec myapp --env MODE=check --workdir /srv -- ./run.sh`,
		DisableFlagsInUseLine: true,
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 1 || len(args) < 2 {
				return ErrExecUsage{}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return runExec(getFlags(), args[0], args[1:], opts)
		},
	}

	cmd.Flags().StringArrayVarP(&opts.env, "env", "e", nil, "environment variable of the command (KEY=value, can be repeated)")
	cmd.Flags().StringVarP(&opts.workdir, "workdir", "w", "", "working directory of the command")

	return cmd
}

// runExec executes the container exec command
func runExec(flags *cli.CommonFlags, containerID string, command []string, opts *execOptions) error {
	if containerID == "" {
		return ErrInvalidContainerConfig{Field: "id", Reason: "container ID is required"}
	}

	// Everything that can be refused here is refused before the command runs.
	envVars, err := parseEnvVars(opts.env)
	if err != nil {
		return err
	}
	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML, cli.OutputFormatTable:
	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	grpcClient := base.Client().Compute()
	if grpcClient == nil {
		return ErrContainerClientNotInitialized{}
	}

	req := &platformv1.ExecContainerRequest{
		Id:         containerID,
		Command:    command,
		WorkingDir: opts.workdir,
	}
	for _, env := range envVars {
		req.Env = append(req.Env, &platformv1.EnvVar{Name: env.Name, Value: env.Value})
	}

	resp, err := computesvc.NewClientFromGRPC(grpcClient).ExecContainer(base.Context(), req)
	if err != nil {
		return ErrContainerOperationFailed{Operation: "exec", ID: containerID, Err: err}
	}

	if flags.OutputFormat == cli.OutputFormatTable {
		err = writeExecOutput(resp)
	} else {
		err = base.Printer().Print(&containerExecResult{
			ContainerID: containerID,
			ExitCode:    int(resp.GetExitCode()),
			Stdout:      string(resp.GetStdout()),
			Stderr:      string(resp.GetStderr()),
		})
	}
	if err != nil {
		return ErrContainerOperationFailed{Operation: "exec", ID: containerID, Err: &WrappedError{Msg: "failed to write the command's output", Err: err}}
	}

	if code := int(resp.GetExitCode()); code != 0 {
		// The command's own output is the whole report: nothing is added to it.
		return &cli.RenderedError{Err: &cli.ExitError{Code: code, Err: ErrExecExited{ID: containerID, Code: code}}}
	}
	return nil
}

// writeExecOutput writes each output of the command to the stream it was
// written to in the container, byte for byte
func writeExecOutput(resp *platformv1.ExecContainerResponse) error {
	if _, err := os.Stdout.Write(resp.GetStdout()); err != nil {
		return err
	}
	_, err := os.Stderr.Write(resp.GetStderr())
	return err
}
