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
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/conformance/provider"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// fakeHost is an embedded platformd without services. It counts its stops.
type fakeHost struct{ stops int }

func (h *fakeHost) Services() *embedded.ServiceRegistry { return &embedded.ServiceRegistry{} }

func (h *fakeHost) Stop(context.Context) error {
	h.stops++
	return nil
}

func embeddedFlags(format cli.OutputFormat, host cli.EmbeddedHost) *cli.CommonFlags {
	return &cli.CommonFlags{
		OutputFormat: format,
		NoColor:      true,
		GetContext: func() (*cli.Context, error) {
			return &cli.Context{Name: "test", Type: cli.ContextTypeEmbedded}, nil
		},
		StartEmbedded: func(context.Context, *cli.Context) (cli.EmbeddedHost, error) { return host, nil },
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
	host := &fakeHost{}
	out, err := run(t, embeddedFlags(cli.OutputFormatTable, host),
		check("first", "a note", nil), check("second", "", provider.Skip("not here")))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	for _, want := range []string{"first", "passed", "a note", "second", "skipped", "not here", "1 passed, 0 failed, 1 skipped"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if host.stops != 1 {
		t.Errorf("the embedded platformd was stopped %d times, want 1", host.stops)
	}
}

func TestProvider_FailedCheckExitsNonZero(t *testing.T) {
	out, err := run(t, embeddedFlags(cli.OutputFormatTable, &fakeHost{}),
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
	_, err := run(t, embeddedFlags(cli.OutputFormatTable, &fakeHost{}), check("only", "", provider.Skip("not here")))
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

func TestProvider_YAMLHasTheNamesOfTheJSON(t *testing.T) {
	keys := func(format cli.OutputFormat, decode func([]byte, any) error) map[string]any {
		out, err := run(t, embeddedFlags(format, &fakeHost{}), check("one", "", nil))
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
