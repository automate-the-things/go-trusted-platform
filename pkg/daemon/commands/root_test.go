package commands

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
)

func TestRootCommandProperties(t *testing.T) {
	if rootCmd.Use != "platformd" {
		t.Errorf("expected Use 'platformd', got %s", rootCmd.Use)
	}
	if rootCmd.Short == "" {
		t.Error("Short description should not be empty")
	}
	if rootCmd.Long == "" {
		t.Error("Long description should not be empty")
	}
	if !rootCmd.TraverseChildren {
		t.Error("TraverseChildren should be true")
	}
}

func TestRootCommandSubcommands(t *testing.T) {
	expectedSubs := []string{"serve", "version"}
	commands := rootCmd.Commands()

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

func TestRootCommandPersistentFlags(t *testing.T) {
	expectedFlags := []string{
		"debug", "debug-secrets", "env",
		"platform-dir", "config-dir", "config",
		"log-dir", "ca-dir",
		"intermediate", "so-pin", "pin", "init",
		"raw-so-pin", "raw-pin",
	}

	for _, flagName := range expectedFlags {
		flag := rootCmd.PersistentFlags().Lookup(flagName)
		if flag == nil {
			t.Errorf("persistent flag %s should exist", flagName)
		}
	}
}

// TestIntermediateFlagKeepsSelectedCA holds the --intermediate default to 0:
// any other default would override the selected-ca key on every start.
func TestIntermediateFlagKeepsSelectedCA(t *testing.T) {
	if got := rootCmd.PersistentFlags().Lookup("intermediate").DefValue; got != "0" {
		t.Errorf("--intermediate default = %s, want 0", got)
	}
}

func TestVersionCommandProperties(t *testing.T) {
	if versionCmd.Use != "version" {
		t.Errorf("expected Use 'version', got %s", versionCmd.Use)
	}
	if versionCmd.Short == "" {
		t.Error("Short description should not be empty")
	}
	if versionCmd.Long == "" {
		t.Error("Long description should not be empty")
	}
	if versionCmd.Run == nil {
		t.Error("Run should not be nil")
	}
}

func TestVersionCommandExecutes(t *testing.T) {
	// The version command should execute without error (it just prints)
	versionCmd.Run(versionCmd, []string{})
}

// TestVersionCommandPrintsCommitStampsOnly checks that `platformd version`
// prints the commit's stamps (the build date is the commit's time in UTC, as
// the Makefile sets it) and nothing that names the builder or the checkout:
// no build user and no branch (reproducible-builds).
func TestVersionCommandPrintsCommitStampsOnly(t *testing.T) {
	origDate, origTag, origHash := app.BuildDate, app.GitTag, app.GitHash
	defer func() { app.BuildDate, app.GitTag, app.GitHash = origDate, origTag, origHash }()
	app.BuildDate = "2026-12-22T14:52:52Z"
	app.GitTag = "v0.2.0-alpha"
	app.GitHash = "c0fb18299dc492b686b8aa0951a275dee423e1ea"

	var out bytes.Buffer
	versionCmd.SetOut(&out)
	defer versionCmd.SetOut(nil)
	versionCmd.Run(versionCmd, []string{})

	got := out.String()
	for _, want := range []string{
		"Build Date:\t\t2026-12-22T14:52:52Z\n",
		"Git Tag:\t\tv0.2.0-alpha\n",
		"Git Hash:\t\tc0fb18299dc492b686b8aa0951a275dee423e1ea\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("version output lacks %q:\n%s", want, got)
		}
	}
	for _, banned := range []string{"Build User", "Git Branch"} {
		if strings.Contains(got, banned) {
			t.Errorf("version output names %q, which is not a function of the commit:\n%s", banned, got)
		}
	}
}

func TestInitParamsInitialized(t *testing.T) {
	if InitParams == nil {
		t.Fatal("InitParams should be initialized in init()")
	}
}
