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

package compute

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

// logsOptions holds the options for the logs command
type logsOptions struct {
	follow bool
	tail   uint32
	since  string
	until  string
}

// maxLogLines is the most entries a page request may ask for.
const maxLogLines = 5000

// ErrFollowNeedsStream is returned when --follow is used over a transport
// that cannot stream a log.
type ErrFollowNeedsStream struct {
	Transport string
}

// Error returns the error message
func (e ErrFollowNeedsStream) Error() string {
	return "--follow needs a log stream, which only the grpc and unix transports have: this context uses " + e.Transport
}

// ErrInvalidLogsFlag is returned when a flag of the logs command has a value
// the command cannot use.
type ErrInvalidLogsFlag struct {
	Flag   string
	Reason string
}

// Error returns the error message
func (e ErrInvalidLogsFlag) Error() string {
	return fmt.Sprintf("invalid --%s: %s", e.Flag, e.Reason)
}

// checkFollow refuses a transport that has no log stream.
func checkFollow(protocol platform.Protocol) error {
	switch protocol {
	case platform.ProtocolGRPC, platform.ProtocolUnix:
		return nil
	default:
		return ErrFollowNeedsStream{Transport: protocol.String()}
	}
}

// logRange reads --since and --until; an empty one is the zero time.
func (o *logsOptions) logRange() (since, until time.Time, err error) {
	if o.follow && o.until != "" {
		return since, until, ErrInvalidLogsFlag{Flag: "until", Reason: "a followed log has no end"}
	}
	if since, err = parseLogTime("since", o.since); err != nil {
		return since, until, err
	}
	until, err = parseLogTime("until", o.until)
	return since, until, err
}

// parseLogTime reads an RFC 3339 time flag; an empty value is the zero time.
func parseLogTime(flag, text string) (time.Time, error) {
	if text == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return time.Time{}, ErrInvalidLogsFlag{Flag: flag, Reason: fmt.Sprintf("%q is not an RFC 3339 time such as 2026-10-13T08:00:00Z", text)}
	}
	return t, nil
}

// readLogPages reads a log to its end with read, which gives the page at a
// cursor, and hands each entry to emit. With a tail it hands over only the
// last tail entries, once the end is reached.
func readLogPages(tail uint32, read func(cursor string) (*computesvc.LogPage, error), emit func(*computesvc.LogEntry)) error {
	var kept []computesvc.LogEntry
	cursor := ""
	for {
		page, err := read(cursor)
		if err != nil {
			return err
		}
		if tail == 0 {
			for i := range page.Entries {
				emit(&page.Entries[i])
			}
		} else {
			kept = append(kept, page.Entries...)
			if over := len(kept) - int(tail); over > 0 {
				kept = slices.Clone(kept[over:])
			}
		}
		if page.End {
			break
		}
		cursor = page.NextCursor
	}
	for i := range kept {
		emit(&kept[i])
	}
	return nil
}

// newLogsCommand creates the compute logs subcommand
func newLogsCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	opts := &logsOptions{}

	cmd := &cobra.Command{
		Use:   "logs <vm-id>",
		Short: "Get virtual machine logs",
		Long: `Fetch the log of a virtual machine: what its serial console printed.

By default, this command fetches the whole log. Use --tail to limit the
output to the last N entries, and --since and --until to limit it to a time
range. The log is read in pages, which works over every transport.
Use --follow to print new entries as they come. It needs the gRPC or the
Unix socket transport.

Examples:
  # Get the whole log
  platformctl compute logs myvm

  # Get the last 100 entries
  platformctl compute logs myvm --tail 100

  # Get the log of one hour
  platformctl compute logs myvm --since 2026-10-13T08:00:00Z --until 2026-10-13T09:00:00Z

  # Follow the log
  platformctl compute logs myvm --follow

  # Get the log with JSON output
  platformctl compute logs myvm --output json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLogs(getFlags(), args[0], opts)
		},
	}

	cmd.Flags().BoolVarP(&opts.follow, "follow", "f", false, "follow log output")
	cmd.Flags().Uint32VarP(&opts.tail, "tail", "n", 0, "number of entries to show from the end (0 = all)")
	cmd.Flags().StringVar(&opts.since, "since", "", "leave out entries before this RFC 3339 time")
	cmd.Flags().StringVar(&opts.until, "until", "", "leave out entries after this RFC 3339 time (not with --follow)")

	return cmd
}

// runLogs executes the compute logs command
func runLogs(flags *cli.CommonFlags, vmID string, opts *logsOptions) error {
	if vmID == "" {
		return ErrInvalidVMConfig{Field: "id", Reason: "VM ID is required"}
	}
	since, until, err := opts.logRange()
	if err != nil {
		return err
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	grpcClient := base.Client().Compute()
	if grpcClient == nil {
		return ErrComputeClientNotInitialized{}
	}
	client := computesvc.NewClientFromGRPC(grpcClient)
	ctx := base.Context()

	fetch := func(emit func(*computesvc.LogEntry)) error {
		return readLogPages(opts.tail, func(cursor string) (*computesvc.LogPage, error) {
			return client.ReadVMLogs(ctx, &computesvc.ReadVMLogsParams{
				ID:     vmID,
				Since:  since,
				Until:  until,
				Lines:  maxLogLines,
				Cursor: cursor,
			})
		}, emit)
	}
	if opts.follow {
		if err := checkFollow(base.Client().Protocol()); err != nil {
			return err
		}
		fetch = func(emit func(*computesvc.LogEntry)) error {
			return followLogs(ctx, grpcClient, vmID, since, opts.tail, emit)
		}
	}

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return collectAndPrintLogs(base.Printer(), vmID, fetch)

	case cli.OutputFormatTable:
		if err := fetch(func(entry *computesvc.LogEntry) { fmt.Println(entry.Message) }); err != nil {
			return ErrVMOperationFailed{Operation: "logs", ID: vmID, Err: err}
		}
		return nil

	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}

// collectAndPrintLogs collects every entry and prints them in the specified format
func collectAndPrintLogs(printer *cli.Printer, vmID string, fetch func(emit func(*computesvc.LogEntry)) error) error {
	entries := []*computesvc.LogEntry{}
	if err := fetch(func(entry *computesvc.LogEntry) { entries = append(entries, entry) }); err != nil {
		return ErrVMOperationFailed{Operation: "logs", ID: vmID, Err: err}
	}

	result := struct {
		Entries []*computesvc.LogEntry `json:"entries" yaml:"entries"`
		Count   int                    `json:"count" yaml:"count"`
	}{
		Entries: entries,
		Count:   len(entries),
	}

	return printer.Print(result)
}

// followLogs hands over the log and then each new entry, until the stream
// ends.
func followLogs(ctx context.Context, client platformv1.ComputeServiceClient, vmID string, since time.Time, tail uint32, emit func(*computesvc.LogEntry)) error {
	req := &platformv1.GetVMLogsRequest{Id: vmID, Follow: true, TailLines: tail}
	if !since.IsZero() {
		req.Since = timestamppb.New(since)
	}
	stream, err := client.GetVMLogs(ctx, req)
	if err != nil {
		return err
	}
	for {
		entry, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		out := &computesvc.LogEntry{Stream: entry.GetSource(), Message: entry.GetMessage()}
		if entry.GetTimestamp() != nil {
			out.Timestamp = entry.GetTimestamp().AsTime()
		}
		emit(out)
	}
}
