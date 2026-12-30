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

// Package conformance provides the CLI commands that check whether a running
// node keeps the platform's contract. The checks are the SDK's
// (sdk/go/conformance/provider); this package connects and prints.
package conformance

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/conformance/provider"
)

// FailedError reports a node that did not pass the suite.
type FailedError struct {
	// Failed is the number of failed checks. It is zero when no check ran.
	Failed int
}

// Error implements the error interface.
func (e *FailedError) Error() string {
	if e.Failed == 0 {
		return "no check ran on the node"
	}
	return fmt.Sprintf("%d checks failed", e.Failed)
}

// EmbeddedTransportError refuses a context whose transport is embedded. The
// suite asks a running node and changes nothing, and that transport would
// start and initialize a node in this process.
type EmbeddedTransportError struct {
	// Context is the name of the refused context.
	Context string
}

// Error implements the error interface.
func (e *EmbeddedTransportError) Error() string {
	return fmt.Sprintf("the context %q uses the embedded transport, which starts a node instead of asking a running one: "+
		"use the context of a running node, or another --transport", e.Context)
}

// nodeClient is the SDK client of a command. Closing it closes all that the
// command opened.
type nodeClient struct {
	platform.Client
	base *cli.BaseCommand
}

// Close closes the command's connection.
func (c nodeClient) Close() error { return c.base.Close() }

// NewCommand creates the conformance command.
func NewCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "conformance",
		Short: "Check that a node keeps the platform's contract",
	}
	cmd.AddCommand(newProviderCommand(getFlags, provider.PlatformChecks()))
	return cmd
}

// newProviderCommand creates the conformance provider command, which runs the
// given checks.
func newProviderCommand(getFlags func() *cli.CommonFlags, checks []provider.Check) *cobra.Command {
	return &cobra.Command{
		Use:   "provider",
		Short: "Check that a node can host workloads for others",
		Long: `Run the provider suite against a running node and report each check.

The suite asks the node over the transport of the active context. It checks
that the node answers, that its contract number is the one this platformctl
knows, that the node and its components are healthy, and that each service of
the contract answers or says that it is not configured. The services a hosting
node needs must be configured. The suite only reads: it changes nothing on the
node. It refuses the embedded transport, which would start a node of its own.

The command exits with a non-zero code when a check fails, when the node
cannot be reached, or when no check ran. A skipped check is not a pass; its
reason says why it was not asked.

Examples:
  # The node of the active context
  platformctl conformance provider

  # Another node, over another transport, for a script
  platformctl conformance provider --server node1.example.com:9443 --transport grpc -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runProvider(cmd.Context(), cmd.OutOrStdout(), getFlags(), checks)
		},
	}
}

// runProvider runs the checks on the node of the flags' context and prints the
// report to w.
func runProvider(ctx context.Context, w io.Writer, flags *cli.CommonFlags, checks []provider.Check) error {
	if flags == nil || flags.GetContext == nil {
		return cli.ErrNoContextSet{}
	}
	node, err := flags.GetContext()
	if err != nil {
		return &cli.WrappedError{Msg: "failed to get context", Err: err}
	}
	transport := node.ResolveProtocol()
	if transport == platform.ProtocolEmbedded.String() {
		return &EmbeddedTransportError{Context: node.Name}
	}
	suite := provider.NewSuite()
	if err := suite.Add(checks...); err != nil {
		return err
	}
	report := suite.Run(ctx, target(flags, transport))
	if err := printReport(cli.NewPrinterWithWriter(flags.OutputFormat, flags.NoColor, w), flags.OutputFormat, report); err != nil {
		return err
	}
	if !report.Passed {
		return &cli.RenderedError{Err: &FailedError{Failed: report.Failed}}
	}
	return nil
}

// target connects as every other command does, so the context's certificate
// authority, client certificate and token are used in the same way.
func target(flags *cli.CommonFlags, transport string) provider.Target {
	return provider.Target{
		Transport: transport,
		Open: func(ctx context.Context) (*provider.Node, error) {
			base, err := cli.NewBaseCommandContext(ctx, flags)
			if err != nil {
				return nil, err
			}
			return &provider.Node{Transport: transport, Client: nodeClient{Client: base.Client(), base: base}}, nil
		},
	}
}

// printReport prints the report: a row for each check and a summary for
// people, the report itself for programs.
func printReport(printer *cli.Printer, format cli.OutputFormat, report *provider.Report) error {
	if format != cli.OutputFormatTable {
		return printer.Print(report)
	}
	table := cli.NewTableData("check", "transport", "result", "reason")
	for _, result := range report.Results {
		// An error of the node may hold line breaks, which would end the row.
		reason := strings.Join(strings.Fields(result.Reason), " ")
		table.AddRow(result.Check, result.Transport, string(result.Status), reason)
	}
	if err := printer.Print(table); err != nil {
		return err
	}
	printer.Println(fmt.Sprintf("%d passed, %d failed, %d skipped", report.PassedChecks, report.Failed, report.Skipped))
	return nil
}
