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
	"os"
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
	lines      uint32
	cursor     string
	page       bool // one page is read: --lines or --cursor is given
}

// maxLogLines is the most entries a page request may ask for.
const maxLogLines = 5000

// checkPage finds out whether one page is asked for, and refuses what does not
// go with it. changed reports whether a flag was given.
func (o *logsOptions) checkPage(changed func(flag string) bool) error {
	o.page = changed("lines") || changed("cursor")
	switch {
	case !o.page:
		return nil
	case changed("tail"):
		return ErrInvalidLogsFlag{Flag: "tail", Reason: "--lines and --cursor read one page from its start"}
	case o.follow:
		return ErrInvalidLogsFlag{Flag: "follow", Reason: "--lines and --cursor read one page"}
	case changed("lines") && (o.lines < 1 || o.lines > maxLogLines):
		return ErrInvalidLogsFlag{Flag: "lines", Reason: fmt.Sprintf("%d is not in the range 1 to %d", o.lines, maxLogLines)}
	}
	return nil
}

// chooseStreams makes a stream flag given alone select its stream and no
// other: --stderr is the same as --stdout=false. changed reports whether a flag
// was given.
func (o *logsOptions) chooseStreams(changed func(flag string) bool) {
	switch {
	case changed("stdout") && !changed("stderr"):
		o.stderr = !o.stdout
	case changed("stderr") && !changed("stdout"):
		o.stdout = !o.stderr
	}
}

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
a time: an output written to since then is shown in full, as its lines have no
times. The logs are read in pages, which works over every transport.
The daemon refuses --until: it does not know the times of a container's lines.
Use --follow to stream logs in real-time. It needs the gRPC or the Unix
socket transport. A followed log is one JSON object per line of the log with
--output json, and one YAML document with --output yaml.
Both streams of the container are shown. --stdout or --stderr given alone
shows that stream only.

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
  platformctl container logs myapp --stderr

  # Get logs with JSON output
  platformctl container logs myapp --output json

  # Get one page of 200 lines, then the page after it
  platformctl container logs myapp --lines 200 --output json
  platformctl container logs myapp --lines 200 --cursor <next_cursor> --output json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := opts.checkPage(cmd.Flags().Changed); err != nil {
				return err
			}
			opts.chooseStreams(cmd.Flags().Changed)
			flags := getFlags()
			return runLogs(flags, args[0], opts)
		},
	}

	cmd.Flags().BoolVarP(&opts.follow, "follow", "f", false, "follow log output")
	cmd.Flags().Uint32VarP(&opts.tail, "tail", "n", 0, "number of lines to show from the end (0 = all)")
	cmd.Flags().StringVar(&opts.since, "since", "", "leave out lines before this RFC 3339 time")
	cmd.Flags().StringVar(&opts.until, "until", "", "leave out lines after this RFC 3339 time (refused for a container whose lines have no times, and with --follow)")
	cmd.Flags().Uint32Var(&opts.lines, "lines", 0, "read one page of at most this many lines, 1 to 5000 (not with --tail or --follow)")
	cmd.Flags().StringVar(&opts.cursor, "cursor", "", "read one page from this next_cursor of the page before (not with --tail or --follow)")
	cmd.Flags().BoolVarP(&opts.timestamps, "timestamps", "t", false, "show timestamps")
	cmd.Flags().BoolVar(&opts.stdout, "stdout", true, "show the stdout logs; given alone, only them")
	cmd.Flags().BoolVar(&opts.stderr, "stderr", true, "show the stderr logs; given alone, only them")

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

	read := func(lines uint32, cursor string) (*computesvc.LogPage, error) {
		return client.ReadContainerLogs(ctx, &computesvc.ReadContainerLogsParams{
			ID:     containerID,
			Stdout: opts.stdout,
			Stderr: opts.stderr,
			Since:  since,
			Until:  until,
			Lines:  lines,
			Cursor: cursor,
		})
	}
	if opts.page {
		page, err := read(opts.lines, opts.cursor)
		if err != nil {
			return ErrContainerOperationFailed{Operation: "logs", ID: containerID, Err: err}
		}
		return printLogPage(base.Printer(), flags.OutputFormat, page, opts.timestamps)
	}

	fetch := func(emit func(*computesvc.LogEntry)) error {
		return readLogPages(opts.tail, func(cursor string) (*computesvc.LogPage, error) {
			return read(maxLogLines, cursor)
		}, emit)
	}
	if opts.follow {
		if err := checkFollow(base.Client().Protocol()); err != nil {
			return err
		}
		emit := followPrinter(base.Printer(), flags.OutputFormat, opts.timestamps)
		if err := followLogs(ctx, client, containerID, since, opts, emit); err != nil {
			return ErrContainerOperationFailed{Operation: "logs", ID: containerID, Err: err}
		}
		return nil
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

// printLogPage prints one page. In table form standard output holds the log
// lines alone and the cursor after them goes to standard error.
func printLogPage(printer *cli.Printer, format cli.OutputFormat, page *computesvc.LogPage, timestamps bool) error {
	if format == cli.OutputFormatTable {
		for i := range page.Entries {
			printLogEntry(&page.Entries[i], timestamps)
		}
		_, err := fmt.Fprintln(os.Stderr, "next cursor: "+page.NextCursor)
		return err
	}
	return printer.Print(struct {
		Entries    []computesvc.LogEntry `json:"entries" yaml:"entries"`
		Count      int                   `json:"count" yaml:"count"`
		NextCursor string                `json:"next_cursor" yaml:"next_cursor"`
		End        bool                  `json:"end" yaml:"end"`
	}{
		Entries:    append([]computesvc.LogEntry{}, page.Entries...),
		Count:      len(page.Entries),
		NextCursor: page.NextCursor,
		End:        page.End,
	})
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

// followPrinter gives the function that prints an entry of a followed log as
// it arrives: one JSON object or one YAML document per entry, or its line.
func followPrinter(printer *cli.Printer, format cli.OutputFormat, timestamps bool) func(*computesvc.LogEntry) error {
	switch format {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return func(entry *computesvc.LogEntry) error {
			if err := printer.StartEntry(); err != nil {
				return err
			}
			return printer.Print(entry)
		}
	default:
		return func(entry *computesvc.LogEntry) error {
			printLogEntry(entry, timestamps)
			return nil
		}
	}
}

// followLogs hands over the log and then each new part of it, until the
// container's stream ends or emit fails.
func followLogs(ctx context.Context, client *computesvc.Client, containerID string, since time.Time, opts *logsOptions, emit func(*computesvc.LogEntry) error) error {
	return client.GetContainerLogsDomain(ctx, &computesvc.GetContainerLogsParams{
		ID:        containerID,
		Follow:    true,
		TailLines: opts.tail,
		Stdout:    opts.stdout,
		Stderr:    opts.stderr,
		Since:     since,
	}, emit)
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
