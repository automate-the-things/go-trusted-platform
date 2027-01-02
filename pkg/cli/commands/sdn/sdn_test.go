package sdn

import (
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

func testGetFlags() func() *cli.CommonFlags {
	return func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	}
}

func TestNewCommand(t *testing.T) {
	cmd := NewCommand(testGetFlags())
	if cmd == nil {
		t.Fatal("NewCommand returned nil")
	}
	if cmd.Use != "sdn" {
		t.Errorf("expected Use 'sdn', got %s", cmd.Use)
	}
	if cmd.Short != "SDN networking operations" {
		t.Errorf("unexpected Short: %s", cmd.Short)
	}
	if cmd.Long == "" {
		t.Error("Long description should not be empty")
	}
}

func TestNewCommandSubcommands(t *testing.T) {
	cmd := NewCommand(testGetFlags())

	expectedSubs := []string{
		"bridge", "port", "flow", "vlan",
		"overlay", "gateway", "ipam", "policy", "topology", "zone",
	}

	commands := cmd.Commands()
	if len(commands) != len(expectedSubs) {
		t.Errorf("expected %d subcommands, got %d", len(expectedSubs), len(commands))
	}

	for _, expected := range expectedSubs {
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

// dhtWord matches the word DHT in any letter case, but not as part of a
// longer word such as "width".
var dhtWord = regexp.MustCompile(`(?i)\bdht\b`)

// p2pWord matches the word P2P in any letter case. The tunnel-p2p IPAM
// range is a point-to-point link range, not a peer-to-peer role, so a name
// ending in "-p2p" does not match.
var p2pWord = regexp.MustCompile(`(?i)(^|[^-\w])p2p\b`)

// TestSDNCommands_HelpNamesNoDHTOrP2P checks that no help text under
// `platformctl sdn` offers a DHT, which the platform no longer has, or a
// P2P role, which no gateway mode has.
func TestSDNCommands_HelpNamesNoDHTOrP2P(t *testing.T) {
	root := NewCommand(testGetFlags())

	visited := map[string]bool{}
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		path := cmd.CommandPath()
		visited[path] = true
		for field, text := range map[string]string{
			"Use":     cmd.Use,
			"Short":   cmd.Short,
			"Long":    cmd.Long,
			"Example": cmd.Example,
		} {
			if dhtWord.MatchString(text) {
				t.Errorf("%s: %s names a DHT: %q", path, field, text)
			}
			if p2pWord.MatchString(text) {
				t.Errorf("%s: %s names P2P: %q", path, field, text)
			}
		}
		checkFlag := func(f *pflag.Flag) {
			if dhtWord.MatchString(f.Usage) {
				t.Errorf("%s: flag --%s usage names a DHT: %q", path, f.Name, f.Usage)
			}
			if p2pWord.MatchString(f.Usage) {
				t.Errorf("%s: flag --%s usage names P2P: %q", path, f.Name, f.Usage)
			}
		}
		cmd.LocalFlags().VisitAll(checkFlag)
		cmd.PersistentFlags().VisitAll(checkFlag)
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(root)

	for _, want := range []string{"sdn gateway", "sdn gateway mode set", "sdn ipam"} {
		if !visited[want] {
			t.Errorf("walk did not reach %q", want)
		}
	}
}

func TestNewCLIContext(t *testing.T) {
	ctx, cancel := newCLIContext()
	defer cancel()

	if ctx == nil {
		t.Fatal("context should not be nil")
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("context should have a deadline")
	}

	remaining := time.Until(deadline)
	if remaining <= 0 || remaining > defaultCLITimeout+time.Second {
		t.Errorf("unexpected deadline: %v remaining", remaining)
	}
}

func TestNewCLIContextCancellation(t *testing.T) {
	ctx, cancel := newCLIContext()
	cancel()

	select {
	case <-ctx.Done():
		// expected
	default:
		t.Error("context should be done after cancel")
	}

	if ctx.Err() != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", ctx.Err())
	}
}

func TestDefaultCLITimeout(t *testing.T) {
	if defaultCLITimeout != 30*time.Second {
		t.Errorf("expected 30s timeout, got %v", defaultCLITimeout)
	}
}
