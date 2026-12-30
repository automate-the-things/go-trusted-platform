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
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

// logsOptions holds the options for the logs command
type logsOptions struct {
	follow     bool
	tail       uint32
	since      string
	until      string
	timestamps bool
	stdout     bool
	stderr     bool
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

// newLogsCommand creates the container logs subcommand
func newLogsCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	opts := &logsOptions{}

	cmd := &cobra.Command{
		Use:   "logs <container-id>",
		Short: "Get container logs",
		Long: `Fetch the logs of a container.

By default, this command fetches all logs from the container.
Use --tail to limit the output to the last N lines, and --since to start at
a time. The logs are read in pages, which works over every transport.
The daemon refuses --until: it does not know the times of a container's lines.
Use --follow to stream logs in real-time. It needs the gRPC or the Unix
socket transport.

Examples:
  # Get all logs
  platformctl container logs myapp

  # Get last 100 lines
  platformctl container logs myapp --tail 100

  # Get the logs from a time on
  platformctl container logs myapp --since 2026-10-13T08:00:00Z

  # Follow log output
  platformctl container logs myapp --follow

  # Show the time each followed line was read
  platformctl container logs myapp --follow --timestamps

  # Get only stderr
  platformctl container logs myapp --stdout=false

  # Get logs with JSON output
  platformctl container logs myapp --output json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := getFlags()
			return runLogs(flags, args[0], opts)
		},
	}

	cmd.Flags().BoolVarP(&opts.follow, "follow", "f", false, "follow log output")
	cmd.Flags().Uint32VarP(&opts.tail, "tail", "n", 0, "number of lines to show from the end (0 = all)")
	cmd.Flags().StringVar(&opts.since, "since", "", "leave out lines before this RFC 3339 time")
	cmd.Flags().StringVar(&opts.until, "until", "", "leave out lines after this RFC 3339 time (refused for a container whose lines have no times, and with --follow)")
	cmd.Flags().BoolVarP(&opts.timestamps, "timestamps", "t", false, "show timestamps")
	cmd.Flags().BoolVar(&opts.stdout, "stdout", true, "show stdout logs")
	cmd.Flags().BoolVar(&opts.stderr, "stderr", true, "show stderr logs")

	return cmd
}

// runLogs executes the container logs command
func runLogs(flags *cli.CommonFlags, containerID string, opts *logsOptions) error {
	if containerID == "" {
		return ErrInvalidContainerConfig{Field: "id", Reason: "container ID is required"}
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

	client := computesvc.NewClientFromGRPC(base.Client().Compute())
	ctx := base.Context()

	fetch := func(emit func(*computesvc.LogEntry)) error {
		return readLogPages(opts.tail, func(cursor string) (*computesvc.LogPage, error) {
			return client.ReadContainerLogs(ctx, &computesvc.ReadContainerLogsParams{
				ID:     containerID,
				Stdout: opts.stdout,
				Stderr: opts.stderr,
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
			return followLogs(ctx, client, containerID, since, opts, emit)
		}
	}

	// For JSON/YAML output, collect all logs and print at once
	if flags.OutputFormat == cli.OutputFormatJSON || flags.OutputFormat == cli.OutputFormatYAML {
		return collectAndPrintLogs(base.Printer(), containerID, fetch)
	}

	// For table format, print each entry as it is read
	if err := fetch(func(entry *computesvc.LogEntry) { printLogEntry(entry, opts.timestamps) }); err != nil {
		return ErrContainerOperationFailed{Operation: "logs", ID: containerID, Err: err}
	}
	return nil
}

// collectAndPrintLogs collects all log entries and prints them in the specified format
func collectAndPrintLogs(printer *cli.Printer, containerID string, fetch func(emit func(*computesvc.LogEntry)) error) error {
	entries := []*computesvc.LogEntry{}
	if err := fetch(func(entry *computesvc.LogEntry) { entries = append(entries, entry) }); err != nil {
		return ErrContainerOperationFailed{Operation: "logs", ID: containerID, Err: err}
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

// followLogs hands over the log and then each new part of it, until the
// container's stream ends.
func followLogs(ctx context.Context, client *computesvc.Client, containerID string, since time.Time, opts *logsOptions, emit func(*computesvc.LogEntry)) error {
	return client.GetContainerLogsDomain(ctx, &computesvc.GetContainerLogsParams{
		ID:        containerID,
		Follow:    true,
		TailLines: opts.tail,
		Stdout:    opts.stdout,
		Stderr:    opts.stderr,
		Since:     since,
	}, func(entry *computesvc.LogEntry) error {
		emit(entry)
		return nil
	})
}

// printLogEntry prints a single log entry
func printLogEntry(entry *computesvc.LogEntry, showTimestamp bool) {
	if showTimestamp && !entry.Timestamp.IsZero() {
		ts := entry.Timestamp.UTC().Format(time.RFC3339)
		fmt.Printf("%s %s\n", ts, entry.Message)
	} else {
		fmt.Println(entry.Message)
	}
}
