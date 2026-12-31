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

package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/conformance/provider"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport"
)

// fakeNode is a node without services on a Unix socket. It counts the
// connections that it accepted and that ended.
type fakeNode struct {
	stats.Handler
	socket        string
	opened, ended atomic.Int32
	// anEnd holds a value once a connection has ended.
	anEnd chan struct{}
}

func (n *fakeNode) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context { return ctx }
func (n *fakeNode) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context   { return ctx }
func (n *fakeNode) HandleRPC(context.Context, stats.RPCStats)                         {}

func (n *fakeNode) HandleConn(_ context.Context, s stats.ConnStats) {
	switch s.(type) {
	case *stats.ConnBegin:
		n.opened.Add(1)
	case *stats.ConnEnd:
		n.ended.Add(1)
		select {
		case n.anEnd <- struct{}{}:
		default:
		}
	}
}

func startNode(t *testing.T) *fakeNode {
	t.Helper()
	node := &fakeNode{socket: filepath.Join(t.TempDir(), "p.sock"), anEnd: make(chan struct{}, 1)}
	listener, err := net.Listen("unix", node.socket)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	server := grpc.NewServer(grpc.StatsHandler(node))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return node
}

func nodeFlags(format cli.OutputFormat, node *fakeNode) *cli.CommonFlags {
	return &cli.CommonFlags{
		OutputFormat: format,
		NoColor:      true,
		GetContext: func() (*cli.Context, error) {
			return &cli.Context{Name: "test", Type: cli.ContextTypeLocal,
				Local: &cli.LocalContext{SocketPath: node.socket}}, nil
		},
	}
}

func check(name, note string, err error) provider.Check {
	return provider.Check{
		Name:        name,
		Description: "what " + name + " holds",
		Run:         func(context.Context, *provider.Node) (string, error) { return note, err },
	}
}

func run(t *testing.T, flags *cli.CommonFlags, checks ...provider.Check) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := newProviderCommand(func() *cli.CommonFlags { return flags }, checks)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs(nil)
	cmd.SetOut(&out)
	err := cmd.ExecuteContext(context.Background())
	return out.String(), err
}

func TestProvider_PassPrintsEachCheck(t *testing.T) {
	node := startNode(t)
	first := check("first", "", nil)
	first.Run = func(ctx context.Context, n *provider.Node) (string, error) {
		// The node has no services, so the answer is an error. Asking connects.
		_, err := n.Client.Daemon().GetVersion(ctx, &platformv1.GetVersionRequest{})
		if status.Code(err) != codes.Unimplemented {
			return "", err
		}
		return "a note", nil
	}
	out, err := run(t, nodeFlags(cli.OutputFormatTable, node), first, check("second", "", provider.Skip("not here")))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	for _, want := range []string{"first", "passed", "a note", "second", "skipped", "not here", "1 passed, 0 failed, 1 skipped"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	select {
	case <-node.anEnd:
	case <-time.After(10 * time.Second):
	}
	if opened, ended := node.opened.Load(), node.ended.Load(); opened != 1 || ended != 1 {
		t.Errorf("the node saw %d connections open and %d end, want 1 and 1", opened, ended)
	}
}

// The embedded transport starts and initializes a node, which a suite that
// only reads must never do.
func TestProvider_EmbeddedTransportIsRefusedBeforeAHostStarts(t *testing.T) {
	for name, node := range map[string]*cli.Context{
		"embedded context":   {Name: "standalone", Type: cli.ContextTypeEmbedded},
		"embedded transport": {Name: "standalone", Type: cli.ContextTypeLocal, Protocol: "embedded", Local: &cli.LocalContext{SocketPath: "/none.sock"}},
	} {
		t.Run(name, func(t *testing.T) {
			started := 0
			flags := &cli.CommonFlags{
				OutputFormat: cli.OutputFormatTable,
				GetContext:   func() (*cli.Context, error) { return node, nil },
				StartEmbedded: func(context.Context, *cli.Context) (cli.EmbeddedHost, error) {
					started++
					return nil, errors.New("started")
				},
			}
			out, err := run(t, flags, check("one", "", nil))
			var refused *EmbeddedTransportError
			if !errors.As(err, &refused) || refused.Context != "standalone" || cli.ExitCode(err) == 0 || out != "" {
				t.Errorf("err = %v, out = %q; want the refusal and no report", err, out)
			}
			if started != 0 {
				t.Errorf("StartEmbedded was called %d times", started)
			}
		})
	}
}

func TestProvider_FailedCheckExitsNonZero(t *testing.T) {
	out, err := run(t, nodeFlags(cli.OutputFormatTable, startNode(t)),
		check("good", "", nil), check("bad", "", errors.New("line one\nline two")))
	var failed *FailedError
	if !errors.As(err, &failed) || failed.Failed != 1 {
		t.Fatalf("err = %v, want one failed check", err)
	}
	var stderr bytes.Buffer
	if code := cli.ReportError(&stderr, err); code == 0 || stderr.Len() != 0 {
		t.Errorf("code = %d, stderr = %q; want a non-zero code and a report printed once", code, stderr.String())
	}
	if !strings.Contains(out, "line one line two") {
		t.Errorf("the reason is not on one row:\n%s", out)
	}
}

func TestProvider_NoCheckRanExitsNonZero(t *testing.T) {
	_, err := run(t, nodeFlags(cli.OutputFormatTable, startNode(t)), check("only", "", provider.Skip("not here")))
	var failed *FailedError
	if !errors.As(err, &failed) || failed.Failed != 0 || cli.ExitCode(err) == 0 {
		t.Fatalf("err = %v", err)
	}
}

func TestProvider_UnreachableNodeIsReported(t *testing.T) {
	flags := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatJSON,
		GetContext: func() (*cli.Context, error) {
			return &cli.Context{Name: "test", Type: cli.ContextTypeLocal,
				Local: &cli.LocalContext{SocketPath: filepath.Join(t.TempDir(), "none.sock")}}, nil
		},
	}
	out, err := run(t, flags, provider.PlatformChecks()...)
	if cli.ExitCode(err) == 0 {
		t.Fatal("an unreachable node exits with 0")
	}
	var report provider.Report
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("the output is not a report: %v\n%s", err, out)
	}
	if report.Passed || report.PassedChecks != 0 || report.Skipped > 1 || report.Failed == 0 {
		t.Errorf("report = %+v", report)
	}
	if first := report.Results[0]; first.Check != provider.CheckNodeAnswers || first.Transport != "unix" || first.Status != provider.StatusFailed {
		t.Errorf("first result = %+v", first)
	}
}

// The suite gives an open a time limit, which the connection attempt must see.
func TestProvider_ConnectingEndsWithTheContextOfTheSuite(t *testing.T) {
	var got context.Context
	platform.RegisterProtocol(platform.ProtocolQUIC, func(ctx context.Context, _ *platform.Options) (transport.Adapter, error) {
		got = ctx
		return nil, errors.New("not connected")
	})
	flags := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatJSON,
		GetContext: func() (*cli.Context, error) {
			return &cli.Context{Name: "test", Type: cli.ContextTypeRemote,
				Remote: &cli.RemoteContext{Server: "127.0.0.1:1", Protocol: "quic"}}, nil
		},
	}
	if _, err := run(t, flags, check("one", "", nil)); err == nil {
		t.Error("a node that cannot be opened exits with 0")
	}
	if got == nil {
		t.Fatal("the command did not connect")
	}
	if _, ok := got.Deadline(); !ok {
		t.Error("the connection attempt has no deadline")
	}
}

func TestProvider_YAMLHasTheNamesOfTheJSON(t *testing.T) {
	keys := func(format cli.OutputFormat, decode func([]byte, any) error) map[string]any {
		out, err := run(t, nodeFlags(format, startNode(t)), check("one", "", nil))
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		var got map[string]any
		if err := decode([]byte(out), &got); err != nil {
			t.Fatalf("%s: %v\n%s", format, err, out)
		}
		return got
	}
	fromJSON := keys(cli.OutputFormatJSON, json.Unmarshal)
	fromYAML := keys(cli.OutputFormatYAML, yaml.Unmarshal)
	if len(fromJSON) != len(fromYAML) {
		t.Errorf("JSON = %v, YAML = %v", fromJSON, fromYAML)
	}
	for name := range fromJSON {
		if _, ok := fromYAML[name]; !ok {
			t.Errorf("the YAML has no %q: %v", name, fromYAML)
		}
	}
}

func TestProvider_ContextErrorIsNotAReport(t *testing.T) {
	noContext := errors.New("no such context")
	flags := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatJSON,
		GetContext:   func() (*cli.Context, error) { return nil, noContext },
	}
	out, err := run(t, flags, check("one", "", nil))
	if !errors.Is(err, noContext) || out != "" {
		t.Errorf("err = %v, out = %q", err, out)
	}
	if _, err := run(t, &cli.CommonFlags{}, check("one", "", nil)); err == nil {
		t.Error("flags without a context are accepted")
	}
}

func TestNewCommand_HasProvider(t *testing.T) {
	cmd := NewCommand(func() *cli.CommonFlags { return nil })
	if found, _, err := cmd.Find([]string{"provider"}); err != nil || found.Name() != "provider" {
		t.Fatalf("found = %v, err = %v", found, err)
	}
}
