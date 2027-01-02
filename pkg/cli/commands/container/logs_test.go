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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// logServer serves a log in pages of two entries, as the daemon does: the
// cursor names the entry to go on with. It streams the entries of stream.
type logServer struct {
	platformv1.UnimplementedComputeServiceServer

	log     []*platformv1.LogEntry
	stream  []*platformv1.LogEntry
	goneAt  string        // the cursor whose position is no longer kept
	hold    chan struct{} // the stream waits for it after its first entry
	reads   []*platformv1.ReadContainerLogsRequest
	follows []*platformv1.GetContainerLogsRequest
}

func (s *logServer) ReadContainerLogs(_ context.Context, req *platformv1.ReadContainerLogsRequest) (*platformv1.ReadLogsResponse, error) {
	s.reads = append(s.reads, req)
	from := 0
	if req.GetCursor() != "" {
		if req.GetCursor() == s.goneAt {
			return nil, status.Error(codes.OutOfRange, "log position is gone: the oldest position left is o1")
		}
		var err error
		if from, err = strconv.Atoi(req.GetCursor()); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	to := min(from+2, len(s.log))
	return &platformv1.ReadLogsResponse{Entries: s.log[from:to], NextCursor: strconv.Itoa(to), End: to == len(s.log)}, nil
}

func (s *logServer) GetContainerLogs(req *platformv1.GetContainerLogsRequest, stream grpc.ServerStreamingServer[platformv1.LogEntry]) error {
	s.follows = append(s.follows, req)
	for i, entry := range s.stream {
		if i == 1 && s.hold != nil {
			select {
			case <-s.hold:
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
		}
		if err := stream.Send(entry); err != nil {
			return err
		}
	}
	return nil
}

func logEntries(messages ...string) []*platformv1.LogEntry {
	entries := make([]*platformv1.LogEntry, 0, len(messages))
	for _, message := range messages {
		entries = append(entries, &platformv1.LogEntry{Message: message, Source: "serial"})
	}
	return entries
}

// serveLogs serves srv on a Unix socket and gives the flags of a context that
// uses it.
func serveLogs(t *testing.T, srv platformv1.ComputeServiceServer, format cli.OutputFormat) *cli.CommonFlags {
	t.Helper()
	dir, err := os.MkdirTemp("", "lg")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	sock := filepath.Join(dir, "s.sock")
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)

	gs := grpc.NewServer()
	platformv1.RegisterComputeServiceServer(gs, srv)
	served := make(chan error, 1)
	go func() { served <- gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		if err := <-served; !errors.Is(err, grpc.ErrServerStopped) {
			assert.NoError(t, err)
		}
	})
	return &cli.CommonFlags{
		OutputFormat: format,
		NoColor:      true,
		GetContext: func() (*cli.Context, error) {
			return &cli.Context{Name: "test", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: sock}}, nil
		},
	}
}

// embeddedLogs gives the flags of a context whose platformd is in this
// process, a transport without streams.
func embeddedLogs(srv *logServer) *cli.CommonFlags {
	return &cli.CommonFlags{
		OutputFormat: cli.OutputFormatTable,
		NoColor:      true,
		GetContext: func() (*cli.Context, error) {
			return &cli.Context{Name: "test", Type: cli.ContextTypeEmbedded}, nil
		},
		StartEmbedded: func(context.Context, *cli.Context) (cli.EmbeddedHost, error) {
			return logHost{srv}, nil
		},
	}
}

type logHost struct{ srv *logServer }

func (h logHost) Services() *embedded.ServiceRegistry {
	return &embedded.ServiceRegistry{Compute: h.srv}
}
func (h logHost) Stop(context.Context) error { return nil }

// runLogsCommand runs the logs command with args and gives what it printed.
func runLogsCommand(t *testing.T, flags *cli.CommonFlags, args ...string) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	read := make(chan []byte, 1)
	go func() {
		data, readErr := io.ReadAll(r)
		assert.NoError(t, readErr)
		read <- data
	}()

	cmd := newLogsCommand(func() *cli.CommonFlags { return flags })
	cmd.SetArgs(args)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	orig := os.Stdout
	os.Stdout = w
	runErr := cmd.Execute()
	os.Stdout = orig

	require.NoError(t, w.Close())
	data := <-read
	require.NoError(t, r.Close())
	return string(data), runErr
}

func TestLogs_ReadsEveryPage(t *testing.T) {
	const since, until = "2026-10-13T08:00:00Z", "2026-10-13T09:00:00.5Z"

	t.Run("prints every page in order", func(t *testing.T) {
		srv := &logServer{log: logEntries("one", "two", "three", "four", "five")}
		out, err := runLogsCommand(t, serveLogs(t, srv, cli.OutputFormatTable), "w-1", "--since", since, "--until", until)
		require.NoError(t, err)
		assert.Equal(t, "one\ntwo\nthree\nfour\nfive\n", out)

		require.Len(t, srv.reads, 3)
		for i, cursor := range []string{"", "2", "4"} {
			req := srv.reads[i]
			assert.Equal(t, "w-1", req.GetId())
			assert.Equal(t, cursor, req.GetCursor())
			assert.Equal(t, uint32(5000), req.GetLines())
			assert.Equal(t, since, req.GetSince().AsTime().Format(time.RFC3339Nano), "the range goes with every page")
			assert.Equal(t, until, req.GetUntil().AsTime().Format(time.RFC3339Nano))
		}
		assert.Empty(t, srv.follows)
	})

	t.Run("needs no stream", func(t *testing.T) {
		srv := &logServer{log: logEntries("one", "two", "three")}
		out, err := runLogsCommand(t, embeddedLogs(srv), "w-1")
		require.NoError(t, err)
		assert.Equal(t, "one\ntwo\nthree\n", out)
	})

	for tail, want := range map[string]string{"1": "five\n", "3": "three\nfour\nfive\n", "9": "one\ntwo\nthree\nfour\nfive\n"} {
		t.Run("tail "+tail, func(t *testing.T) {
			srv := &logServer{log: logEntries("one", "two", "three", "four", "five")}
			out, err := runLogsCommand(t, embeddedLogs(srv), "w-1", "--tail", tail)
			require.NoError(t, err)
			assert.Equal(t, want, out)
		})
	}

	t.Run("json", func(t *testing.T) {
		srv := &logServer{log: logEntries("one", "two", "three")}
		out, err := runLogsCommand(t, serveLogs(t, srv, cli.OutputFormatJSON), "w-1")
		require.NoError(t, err)
		var got struct {
			Entries []struct {
				Message string `json:"message"`
			} `json:"entries"`
			Count int `json:"count"`
		}
		require.NoError(t, json.Unmarshal([]byte(out), &got))
		assert.Equal(t, 3, got.Count)
		require.Len(t, got.Entries, 3)
		assert.Equal(t, "three", got.Entries[2].Message)
	})

	t.Run("a position that is gone fails", func(t *testing.T) {
		srv := &logServer{log: logEntries("one", "two", "three"), goneAt: "2"}
		_, err := runLogsCommand(t, serveLogs(t, srv, cli.OutputFormatTable), "w-1")
		var opErr ErrContainerOperationFailed
		require.ErrorAs(t, err, &opErr)
		assert.Equal(t, "logs", opErr.Operation)
		var gone *computesvc.ErrLogPositionGone
		assert.ErrorAs(t, err, &gone)
	})

	for name, args := range map[string][]string{
		"since": {"--since", "yesterday"},
		"until": {"--until", "2026-10-13"},
	} {
		t.Run("refuses a wrong "+name, func(t *testing.T) {
			srv := &logServer{}
			_, err := runLogsCommand(t, embeddedLogs(srv), append([]string{"w-1"}, args...)...)
			var flagErr ErrInvalidLogsFlag
			require.ErrorAs(t, err, &flagErr)
			assert.Equal(t, name, flagErr.Flag)
			assert.Empty(t, srv.reads)
		})
	}
}

// runLogsStderr runs the logs command and gives both of its outputs.
func runLogsStderr(t *testing.T, flags *cli.CommonFlags, args ...string) (stdout, stderr string) {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	require.NoError(t, err)
	orig := os.Stderr
	os.Stderr = file
	stdout, err = runLogsCommand(t, flags, args...)
	os.Stderr = orig
	require.NoError(t, err)
	require.NoError(t, file.Close())
	data, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	return stdout, string(data)
}

func TestLogs_OnePage(t *testing.T) {
	type page struct {
		Entries []struct {
			Message string `json:"message" yaml:"message"`
		} `json:"entries" yaml:"entries"`
		Count      int    `json:"count" yaml:"count"`
		NextCursor string `json:"next_cursor" yaml:"next_cursor"`
		End        *bool  `json:"end" yaml:"end"`
	}
	for format, decode := range map[cli.OutputFormat]func([]byte, any) error{
		cli.OutputFormatJSON: json.Unmarshal,
		cli.OutputFormatYAML: yaml.Unmarshal,
	} {
		t.Run(string(format)+" pages join to the whole log", func(t *testing.T) {
			srv := &logServer{log: logEntries("one", "two", "three")}
			var got []string
			cursor := ""
			for i, end := range []bool{false, true} {
				out, err := runLogsCommand(t, serveLogs(t, srv, format), "w-1", "--lines", "2", "--cursor", cursor)
				require.NoError(t, err)
				require.Len(t, srv.reads, i+1, "one call reads one page")
				assert.Equal(t, uint32(2), srv.reads[i].GetLines())
				assert.Equal(t, cursor, srv.reads[i].GetCursor())
				var p page
				require.NoError(t, decode([]byte(out), &p))
				require.NotNil(t, p.End)
				assert.Equal(t, end, *p.End)
				assert.Equal(t, len(p.Entries), p.Count)
				for _, entry := range p.Entries {
					got = append(got, entry.Message)
				}
				cursor = p.NextCursor
			}
			assert.Equal(t, []string{"one", "two", "three"}, got)
		})
	}

	t.Run("a table keeps the cursor off standard output", func(t *testing.T) {
		srv := &logServer{log: logEntries("one", "two", "three")}
		first, note := runLogsStderr(t, embeddedLogs(srv), "w-1", "--lines", "2")
		assert.Equal(t, "next cursor: 2\n", note)
		second, note := runLogsStderr(t, embeddedLogs(srv), "w-1", "--cursor", "2")
		assert.Equal(t, "next cursor: 3\n", note)
		assert.Equal(t, "one\ntwo\nthree\n", first+second)
		assert.Len(t, srv.reads, 2)
	})

	for name, tc := range map[string]struct {
		flag string
		args []string
	}{
		"lines with tail":    {"tail", []string{"--lines", "2", "--tail", "1"}},
		"cursor with tail":   {"tail", []string{"--cursor", "2", "--tail", "0"}},
		"lines with follow":  {"follow", []string{"--lines", "2", "--follow"}},
		"cursor with follow": {"follow", []string{"--cursor", "2", "--follow"}},
		"no lines":           {"lines", []string{"--lines", "0"}},
		"too many lines":     {"lines", []string{"--lines", "5001"}},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			srv := &logServer{}
			_, err := runLogsCommand(t, embeddedLogs(srv), append([]string{"w-1"}, tc.args...)...)
			var flagErr ErrInvalidLogsFlag
			require.ErrorAs(t, err, &flagErr)
			assert.Equal(t, tc.flag, flagErr.Flag)
			assert.Empty(t, srv.reads)
		})
	}
}

// decodeMessages gives the message of each value that decode finds.
func decodeMessages(t *testing.T, decode func(any) error) []string {
	t.Helper()
	var messages []string
	for {
		var entry struct {
			Message string `json:"message" yaml:"message"`
		}
		err := decode(&entry)
		if errors.Is(err, io.EOF) {
			return messages
		}
		require.NoError(t, err)
		messages = append(messages, entry.Message)
	}
}

// TestLogs_FollowPrintsEachEntry holds the second entry of an open stream back
// until the first one is on standard output.
func TestLogs_FollowPrintsEachEntry(t *testing.T) {
	for format, messages := range map[cli.OutputFormat]func(*testing.T, string) []string{
		cli.OutputFormatJSON: func(t *testing.T, out string) []string {
			return decodeMessages(t, json.NewDecoder(strings.NewReader(out)).Decode)
		},
		cli.OutputFormatYAML: func(t *testing.T, out string) []string {
			return decodeMessages(t, yaml.NewDecoder(strings.NewReader(out)).Decode)
		},
		cli.OutputFormatTable: func(_ *testing.T, out string) []string {
			return strings.Fields(out)
		},
	} {
		t.Run(string(format), func(t *testing.T) {
			srv := &logServer{stream: logEntries("one", "two"), hold: make(chan struct{})}
			flags := serveLogs(t, srv, format)
			r, w, err := os.Pipe()
			require.NoError(t, err)

			printed := make(chan struct{})
			read := make(chan string, 1)
			go func() {
				var out strings.Builder
				seen := false
				lines := bufio.NewScanner(r)
				for lines.Scan() {
					out.WriteString(lines.Text() + "\n")
					if !seen && strings.Contains(lines.Text(), "one") {
						seen = true
						close(printed)
					}
				}
				assert.NoError(t, lines.Err())
				read <- out.String()
			}()
			ended := make(chan struct{})
			released := make(chan struct{})
			go func() {
				defer close(released)
				defer close(srv.hold)
				select {
				case <-printed:
				case <-ended:
				case <-time.After(time.Minute): // only a command that keeps the entry back gets here
					t.Error("the first entry is not printed while the stream is open")
				}
			}()

			cmd := newLogsCommand(func() *cli.CommonFlags { return flags })
			cmd.SetArgs([]string{"w-1", "--follow"})
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			orig := os.Stdout
			os.Stdout = w
			runErr := cmd.Execute()
			os.Stdout = orig
			close(ended)
			<-released
			require.NoError(t, w.Close())
			out := <-read
			require.NoError(t, r.Close())

			require.NoError(t, runErr)
			assert.Equal(t, []string{"one", "two"}, messages(t, out))
		})
	}
}

func TestLogs_FollowNeedsAStream(t *testing.T) {
	t.Run("streams over the unix socket", func(t *testing.T) {
		srv := &logServer{stream: logEntries("old", "new")}
		out, err := runLogsCommand(t, serveLogs(t, srv, cli.OutputFormatTable), "w-1", "--follow", "--tail", "7", "--since", "2026-10-13T08:00:00Z")
		require.NoError(t, err)
		assert.Equal(t, "old\nnew\n", out)
		assert.Empty(t, srv.reads)
		require.Len(t, srv.follows, 1)
		assert.Equal(t, "w-1", srv.follows[0].GetId())
		assert.True(t, srv.follows[0].GetFollow())
		assert.Equal(t, uint32(7), srv.follows[0].GetTailLines())
		assert.Equal(t, int64(1791878400), srv.follows[0].GetSince().GetSeconds())
	})

	t.Run("fails over a transport without streams", func(t *testing.T) {
		srv := &logServer{log: logEntries("one")}
		out, err := runLogsCommand(t, embeddedLogs(srv), "w-1", "--follow")
		assert.Equal(t, ErrFollowNeedsStream{Transport: "embedded"}, err)
		assert.ErrorContains(t, err, "grpc and unix")
		assert.Empty(t, out)
		assert.Empty(t, srv.reads, "a page is no answer to --follow")
	})

	for protocol, streams := range map[platform.Protocol]bool{
		platform.ProtocolGRPC:     true,
		platform.ProtocolUnix:     true,
		platform.ProtocolREST:     false,
		platform.ProtocolQUIC:     false,
		platform.ProtocolMCP:      false,
		platform.ProtocolEmbedded: false,
	} {
		t.Run(protocol.String(), func(t *testing.T) {
			err := checkFollow(protocol)
			if streams {
				assert.NoError(t, err)
				return
			}
			assert.Equal(t, ErrFollowNeedsStream{Transport: protocol.String()}, err)
		})
	}

	t.Run("refuses until", func(t *testing.T) {
		_, err := runLogsCommand(t, embeddedLogs(&logServer{}), "w-1", "--follow", "--until", "2026-10-13T08:00:00Z")
		var flagErr ErrInvalidLogsFlag
		require.ErrorAs(t, err, &flagErr)
		assert.Equal(t, "until", flagErr.Flag)
	})
}

func TestLogs_ChoosesTheOutputs(t *testing.T) {
	srv := &logServer{log: logEntries("one", "two", "three")}
	_, err := runLogsCommand(t, embeddedLogs(srv), "w-1", "--stdout=false")
	require.NoError(t, err)
	require.Len(t, srv.reads, 2)
	for _, req := range srv.reads {
		assert.False(t, req.GetStdout())
		assert.True(t, req.GetStderr(), "the outputs go with every page")
	}
}

// TestLogsCommand_StreamFlagsSelectStreams: a stream flag given alone selects
// its stream and leaves the other one out.
func TestLogsCommand_StreamFlagsSelectStreams(t *testing.T) {
	for name, tc := range map[string]struct {
		args           []string
		stdout, stderr bool
	}{
		"neither":             {nil, true, true},
		"stderr alone":        {[]string{"--stderr"}, false, true},
		"stdout alone":        {[]string{"--stdout"}, true, false},
		"both":                {[]string{"--stdout", "--stderr"}, true, true},
		"stdout switched off": {[]string{"--stdout=false"}, false, true},
		"stderr switched off": {[]string{"--stderr=false"}, true, false},
		"one on, one off":     {[]string{"--stdout=false", "--stderr=true"}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &logServer{log: logEntries("one")}
			_, err := runLogsCommand(t, embeddedLogs(srv), append([]string{"w-1"}, tc.args...)...)
			require.NoError(t, err)
			require.Len(t, srv.reads, 1)
			assert.Equal(t, tc.stdout, srv.reads[0].GetStdout(), "standard output")
			assert.Equal(t, tc.stderr, srv.reads[0].GetStderr(), "standard error")

			srv = &logServer{stream: logEntries("one")}
			_, err = runLogsCommand(t, serveLogs(t, srv, cli.OutputFormatTable), append([]string{"w-1", "--follow"}, tc.args...)...)
			require.NoError(t, err)
			require.Len(t, srv.follows, 1)
			assert.Equal(t, tc.stdout, srv.follows[0].GetStdout(), "followed standard output")
			assert.Equal(t, tc.stderr, srv.follows[0].GetStderr(), "followed standard error")
		})
	}
}

func TestNewLogsCommand(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	}

	cmd := newLogsCommand(getFlags)

	if cmd == nil {
		t.Fatal("newLogsCommand returned nil")
	}

	if cmd.Use != "logs <container-id>" {
		t.Errorf("expected Use to be 'logs <container-id>', got %q", cmd.Use)
	}

	if cmd.Short != "Get container logs" {
		t.Errorf("unexpected Short description: %q", cmd.Short)
	}
}

func TestNewLogsCommand_HasLongDescription(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newLogsCommand(getFlags)

	if cmd.Long == "" {
		t.Error("Long description should not be empty")
	}
}

func TestNewLogsCommand_Flags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newLogsCommand(getFlags)

	tests := []struct {
		name      string
		shorthand string
		defValue  string
	}{
		{"follow", "f", "false"},
		{"tail", "n", "0"},
		{"timestamps", "t", "false"},
		{"stdout", "", "true"},
		{"stderr", "", "true"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flag := cmd.Flags().Lookup(tt.name)
			if flag == nil {
				t.Errorf("--%s flag not found", tt.name)
				return
			}

			if tt.shorthand != "" && flag.Shorthand != tt.shorthand {
				t.Errorf("--%s flag shorthand: got %q, want %q", tt.name, flag.Shorthand, tt.shorthand)
			}

			if flag.DefValue != tt.defValue {
				t.Errorf("--%s flag default: got %q, want %q", tt.name, flag.DefValue, tt.defValue)
			}
		})
	}
}

func TestNewLogsCommand_RequiresOneArg(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newLogsCommand(getFlags)

	if cmd.Args == nil {
		t.Error("Args should not be nil")
	}

	err := cmd.Args(cmd, []string{})
	if err == nil {
		t.Error("expected error when no args provided")
	}

	err = cmd.Args(cmd, []string{"container-id"})
	if err != nil {
		t.Errorf("unexpected error with one arg: %v", err)
	}
}

func TestRunLogs_EmptyContainerID(t *testing.T) {
	flags := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatTable,
	}
	opts := &logsOptions{follow: false, tail: 0, timestamps: false, stdout: true, stderr: true}

	err := runLogs(flags, "", opts)
	if err == nil {
		t.Error("expected error for empty container ID")
	}

	if _, ok := err.(ErrInvalidContainerConfig); !ok {
		t.Errorf("expected ErrInvalidContainerConfig, got %T", err)
	}
}

func TestLogsOptions_Defaults(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newLogsCommand(getFlags)

	follow, err := cmd.Flags().GetBool("follow")
	if err != nil {
		t.Fatalf("error getting follow flag: %v", err)
	}
	if follow {
		t.Error("expected default follow to be false")
	}

	tail, err := cmd.Flags().GetUint32("tail")
	if err != nil {
		t.Fatalf("error getting tail flag: %v", err)
	}
	if tail != 0 {
		t.Errorf("expected default tail to be 0, got %d", tail)
	}

	timestamps, err := cmd.Flags().GetBool("timestamps")
	if err != nil {
		t.Fatalf("error getting timestamps flag: %v", err)
	}
	if timestamps {
		t.Error("expected default timestamps to be false")
	}

	stdout, err := cmd.Flags().GetBool("stdout")
	if err != nil {
		t.Fatalf("error getting stdout flag: %v", err)
	}
	if !stdout {
		t.Error("expected default stdout to be true")
	}

	stderr, err := cmd.Flags().GetBool("stderr")
	if err != nil {
		t.Fatalf("error getting stderr flag: %v", err)
	}
	if !stderr {
		t.Error("expected default stderr to be true")
	}
}
