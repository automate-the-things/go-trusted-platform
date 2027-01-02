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
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	daemonsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewServiceCommand(t *testing.T) {
	cmd := NewServiceCommand(func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	})

	if cmd == nil {
		t.Fatal("NewServiceCommand returned nil")
	}

	if cmd.Use != "service" {
		t.Errorf("expected Use to be 'service', got %s", cmd.Use)
	}

	if cmd.Short != "Query platform services" {
		t.Errorf("unexpected Short description: %s", cmd.Short)
	}
}

func TestServiceCommandSubcommands(t *testing.T) {
	cmd := NewServiceCommand(func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	})

	// Row daemon (#3329): every service belongs to the platformd process,
	// so there is no start, stop or restart, only list and status.
	expectedSubcommands := []string{
		"list",
		"status",
	}

	commands := cmd.Commands()
	if len(commands) != len(expectedSubcommands) {
		t.Errorf("expected %d subcommands, got %d", len(expectedSubcommands), len(commands))
	}

	for _, expected := range expectedSubcommands {
		found := false
		for _, subcmd := range commands {
			if subcmd.Name() == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected subcommand %s not found", expected)
		}
	}
}

func TestNewServiceListCommand(t *testing.T) {
	cmd := newServiceListCommand(func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	})

	if cmd == nil {
		t.Fatal("newServiceListCommand returned nil")
	}

	if cmd.Use != "list" {
		t.Errorf("expected Use to be 'list', got %s", cmd.Use)
	}

	if cmd.RunE == nil {
		t.Error("RunE should not be nil")
	}
}

func TestNewServiceStatusCommand(t *testing.T) {
	cmd := newServiceStatusCommand(func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	})

	if cmd == nil {
		t.Fatal("newServiceStatusCommand returned nil")
	}

	if cmd.Use != "status <service-type>" {
		t.Errorf("expected Use to be 'status <service-type>', got %s", cmd.Use)
	}

	if cmd.RunE == nil {
		t.Error("RunE should not be nil")
	}
}

func TestServiceCommandStructures(t *testing.T) {
	tests := []struct {
		name    string
		cmdFunc func(func() *cli.CommonFlags) *cobra.Command
	}{
		{"list", newServiceListCommand},
		{"status", newServiceStatusCommand},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := tt.cmdFunc(func() *cli.CommonFlags {
				return &cli.CommonFlags{}
			})

			if cmd.Long == "" {
				t.Errorf("%s command: Long description should not be empty", tt.name)
			}
		})
	}
}

func TestServiceCommandArgs(t *testing.T) {
	tests := []struct {
		name        string
		cmdFunc     func(func() *cli.CommonFlags) *cobra.Command
		expectsArgs bool
	}{
		{"list", newServiceListCommand, false},
		{"status", newServiceStatusCommand, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := tt.cmdFunc(func() *cli.CommonFlags {
				return &cli.CommonFlags{}
			})

			// List command doesn't require args, others do
			if tt.expectsArgs {
				if cmd.Args == nil {
					t.Errorf("%s command: Args validation should not be nil", tt.name)
				}
			}
		})
	}
}

func TestServiceListRunEWithNoConnection(t *testing.T) {
	cmd := newServiceListCommand(func() *cli.CommonFlags {
		return &cli.CommonFlags{
			GetContext: func() (*cli.Context, error) {
				return nil, cli.ErrContextNotFound{Context: "test"}
			},
		}
	})

	err := cmd.RunE(cmd, []string{})
	if err == nil {
		t.Error("expected error when connection fails")
	}
}

func TestServiceStatusRunEWithNoConnection(t *testing.T) {
	cmd := newServiceStatusCommand(func() *cli.CommonFlags {
		return &cli.CommonFlags{
			GetContext: func() (*cli.Context, error) {
				return nil, cli.ErrContextNotFound{Context: "test"}
			},
		}
	})

	err := cmd.RunE(cmd, []string{"tpm"})
	if err == nil {
		t.Error("expected error when connection fails")
	}
}

func TestServiceCommandLongDescription(t *testing.T) {
	cmd := NewServiceCommand(func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	})

	expectedLong := "List platform services and query the status of one. Every service\nbelongs to the platformd process, so there is no start, stop or restart."
	if cmd.Long != expectedLong {
		t.Errorf("unexpected Long description: got %s, want %s", cmd.Long, expectedLong)
	}
}

func TestServiceSubcommandShortDescriptions(t *testing.T) {
	tests := []struct {
		name          string
		cmdFunc       func(func() *cli.CommonFlags) *cobra.Command
		expectedShort string
	}{
		{"list", newServiceListCommand, "List all services"},
		{"status", newServiceStatusCommand, "Get service status"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := tt.cmdFunc(func() *cli.CommonFlags {
				return &cli.CommonFlags{}
			})

			if cmd.Short != tt.expectedShort {
				t.Errorf("expected Short '%s', got '%s'", tt.expectedShort, cmd.Short)
			}
		})
	}
}

func TestErrInvalidServiceTypeMessage(t *testing.T) {
	err := cli.ErrInvalidServiceType{Type: "custom"}
	expected := "invalid service type: custom"

	if err.Error() != expected {
		t.Errorf("expected error message '%s', got '%s'", expected, err.Error())
	}
}

// executeRoot runs the production root command, its persistent pre-run hook
// included, with args and returns what it printed. The flag globals and the
// command's streams are restored afterwards.
func executeRoot(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(args)
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
		configPath = ""
		outputFormat = "table"
		protocolOverride = ""
		config = nil
	})
	err := rootCmd.Execute()
	return out.String(), err
}

// TestBareServicePrintsHelpWithBrokenConfig proves `platformctl service`
// with no verb prints its help and exits 0 even when the configuration
// cannot be loaded (docs/daemon/cli.md §1, §4.4): the group's own pre-run
// hook skips the root's config-loading hook for the bare group. A verb under the
// same broken configuration is refused by that hook, so the configuration
// here is one the hook does refuse.
func TestBareServicePrintsHelpWithBrokenConfig(t *testing.T) {
	broken := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(broken, []byte("current_context: [oops\n  : : bad\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	out, err := executeRoot(t, "--config", broken, "service")
	if err != nil {
		t.Fatalf("platformctl service: err = %v, want help and exit 0", err)
	}
	for _, verb := range []string{"list", "status"} {
		if !strings.Contains(out, verb) {
			t.Errorf("help does not list %q:\n%s", verb, out)
		}
	}
	if !strings.Contains(out, "platformctl service [command]") {
		t.Errorf("output is not the service help:\n%s", out)
	}

	_, err = executeRoot(t, "--config", broken, "service", "status", "dns")
	if err == nil || !strings.Contains(err.Error(), "failed to load config") {
		t.Fatalf("service status under the broken config: err = %v, want the pre-run hook's config refusal", err)
	}

	// The bare group skips only the config load: -o and --transport are
	// still checked before any verb, so a bad value exits 1 (docs/daemon/cli.md).
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"output", []string{"--config", broken, "-o", "xml", "service"}, "xml"},
		{"transport", []string{"--config", broken, "--transport", "foo", "service"}, "invalid --transport"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := executeRoot(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("platformctl %s: err = %v, want a refusal naming %q", strings.Join(tc.args, " "), err, tc.want)
			}
		})
	}
}

// TestServiceCommandRejectsRemovedVerbs pins #3355: start, stop and restart
// are gone, and asking for one fails, as an unknown verb does, while bare
// `service` still prints help and succeeds.
func TestServiceCommandRejectsRemovedVerbs(t *testing.T) {
	run := func(args ...string) (string, error) {
		root := &cobra.Command{Use: "platformctl", SilenceUsage: true, SilenceErrors: true}
		root.AddCommand(NewServiceCommand(func() *cli.CommonFlags {
			return &cli.CommonFlags{OutputFormat: cli.OutputFormatTable}
		}))
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(args)
		err := root.Execute()
		return out.String(), err
	}

	for _, verb := range []string{"start", "stop", "restart", "reload"} {
		_, err := run("service", verb, "webservice")
		if err == nil {
			t.Errorf("service %s webservice succeeded; want an error", verb)
			continue
		}
		if !strings.Contains(err.Error(), `unknown command "`+verb+`" for "platformctl service"`) {
			t.Errorf("service %s webservice: unexpected error %q", verb, err)
		}
	}

	// The old flags of stop and restart do not bring them back either.
	if _, err := run("service", "stop", "webservice", "--force", "--timeout", "10"); err == nil {
		t.Error("service stop webservice --force succeeded; want an error")
	}

	out, err := run("service")
	if err != nil {
		t.Fatalf("bare service failed: %v", err)
	}
	if !strings.Contains(out, "Usage:") || !strings.Contains(out, "list") || !strings.Contains(out, "status") {
		t.Errorf("bare service did not print help: %q", out)
	}
}

// TestServiceCommandBareHelpSkipsConfig runs the production root command, with
// its PersistentPreRunE, against a malformed config (#3384): bare `service`
// still prints help and succeeds, a removed verb still fails as an unknown
// command, and `service list` still loads the config and fails on it.
func TestServiceCommandBareHelpSkipsConfig(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(bad, []byte("contexts: [unterminated\n\t: :"), 0o600); err != nil {
		t.Fatal(err)
	}
	savedPath, savedFormat, savedConfig := configPath, outputFormat, config
	t.Cleanup(func() {
		configPath, outputFormat, config = savedPath, savedFormat, savedConfig
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	configPath, outputFormat = bad, "table"

	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&out)
		rootCmd.SetArgs(args)
		err := rootCmd.Execute()
		return out.String(), err
	}

	out, err := run("service")
	if err != nil {
		t.Fatalf("bare service with a malformed config failed: %v", err)
	}
	if !strings.Contains(out, "Usage:") || !strings.Contains(out, "list") || !strings.Contains(out, "status") {
		t.Errorf("bare service did not print help: %q", out)
	}

	if _, err := run("service", "restart", "webservice"); err == nil ||
		!strings.Contains(err.Error(), `unknown command "restart" for "platformctl service"`) {
		t.Errorf("service restart webservice: got %v, want unknown command", err)
	}

	if _, err := run("service", "list"); err == nil ||
		!strings.Contains(err.Error(), "failed to load config") {
		t.Errorf("service list with a malformed config: got %v, want a config error", err)
	}
}

// TestServiceCommandRunsTheNearestAncestorHookOnce mounts `service` under an
// intermediate command that has its own hook, once as PersistentPreRunE and
// once as PersistentPreRun, below a root that has another (#3463). `list`
// and `status` run the intermediate hook exactly once, for the executing
// command, and never the root's, as Cobra does for a group with no hook.
func TestServiceCommandRunsTheNearestAncestorHookOnce(t *testing.T) {
	type hookKind struct {
		name  string
		mount func(mid *cobra.Command, hook func(c *cobra.Command))
	}
	kinds := []hookKind{
		{"PersistentPreRunE", func(mid *cobra.Command, hook func(c *cobra.Command)) {
			mid.PersistentPreRunE = func(c *cobra.Command, _ []string) error {
				hook(c)
				return nil
			}
		}},
		{"PersistentPreRun", func(mid *cobra.Command, hook func(c *cobra.Command)) {
			mid.PersistentPreRun = func(c *cobra.Command, _ []string) { hook(c) }
		}},
	}
	verbs := [][]string{{"list"}, {"status", "tpm"}}

	for _, kind := range kinds {
		for _, verb := range verbs {
			t.Run(kind.name+"/"+verb[0], func(t *testing.T) {
				rootCalls := 0
				root := &cobra.Command{
					Use: "platformctl", SilenceUsage: true, SilenceErrors: true,
					PersistentPreRunE: func(*cobra.Command, []string) error {
						rootCalls++
						return nil
					},
				}
				mid := &cobra.Command{Use: "ctl"}
				var midRan []string
				kind.mount(mid, func(c *cobra.Command) { midRan = append(midRan, c.Name()) })
				// No GetContext: the verb fails before any dial, after the hook.
				mid.AddCommand(NewServiceCommand(func() *cli.CommonFlags {
					return &cli.CommonFlags{OutputFormat: cli.OutputFormatTable}
				}))
				root.AddCommand(mid)
				var out bytes.Buffer
				root.SetOut(&out)
				root.SetErr(&out)
				root.SetArgs(append([]string{"ctl", "service"}, verb...))
				_ = root.Execute()

				if len(midRan) != 1 || midRan[0] != verb[0] {
					t.Errorf("ctl service %s: intermediate %s ran for %v, want exactly once for %q",
						strings.Join(verb, " "), kind.name, midRan, verb[0])
				}
				if rootCalls != 0 {
					t.Errorf("ctl service %s: root hook ran %d times, want 0 under an intermediate hook",
						strings.Join(verb, " "), rootCalls)
				}
			})
		}
	}
}

func TestServiceStatus_RejectsAnUnknownServiceType(t *testing.T) {
	d := &recordingDaemon{}
	getFlags, _ := embeddedDaemonFlags(d, cli.OutputFormatTable)

	_, err := runCommand(t, NewServiceCommand(getFlags), "status", "no-such-service")

	var unknown *daemonsvc.ErrUnknownServiceType
	require.ErrorAs(t, err, &unknown)
	assert.Nil(t, d.serviceStatus, "nothing is sent for an unknown service type")
}
