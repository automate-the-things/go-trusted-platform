package commands

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestRootCommandProperties(t *testing.T) {
	if rootCmd.Use != "gatewayd" {
		t.Errorf("expected Use 'gatewayd', got %s", rootCmd.Use)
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
		"config", "debug", "log-format",
		"log-level", "data-dir", "config-dir",
	}

	for _, flagName := range expectedFlags {
		flag := rootCmd.PersistentFlags().Lookup(flagName)
		if flag == nil {
			t.Errorf("persistent flag %s should exist", flagName)
		}
	}
}

func TestVersionCommandProperties(t *testing.T) {
	if versionCmd.Use != "version" {
		t.Errorf("expected Use 'version', got %s", versionCmd.Use)
	}
	if versionCmd.Short == "" {
		t.Error("Short description should not be empty")
	}
	if versionCmd.Run == nil {
		t.Error("Run should not be nil")
	}
}

func TestVersionCommandExecutes(t *testing.T) {
	versionCmd.Run(versionCmd, []string{})
}

// TestVersionCommandPrintsCommitStampsOnly checks that `gatewayd version`
// prints the commit's stamps and nothing that names the builder or the
// checkout: no build user and no branch (reproducible-builds).
func TestVersionCommandPrintsCommitStampsOnly(t *testing.T) {
	origDate, origTag, origHash := BuildDate, GitTag, GitHash
	defer func() { BuildDate, GitTag, GitHash = origDate, origTag, origHash }()
	BuildDate = "2026-12-22T14:52:52Z"
	GitTag = "v0.2.0-alpha"
	GitHash = "c0fb18299dc492b686b8aa0951a275dee423e1ea"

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

func TestServeCommandProperties(t *testing.T) {
	if serveCmd.Use != "serve" {
		t.Errorf("expected Use 'serve', got %s", serveCmd.Use)
	}
	if serveCmd.Short == "" {
		t.Error("Short description should not be empty")
	}
	if serveCmd.RunE == nil {
		t.Error("RunE should not be nil")
	}
}

func TestServeCommandFlags(t *testing.T) {
	// --modes flag should NOT exist (removed in config-driven refactor)
	modesFlag := serveCmd.Flags().Lookup("modes")
	if modesFlag != nil {
		t.Error("modes flag should not exist (config-driven service loading)")
	}

	// Every listener and the BGP speaker come from the config file. These
	// flags once existed with hard-coded defaults (--listen :8080) that
	// nothing read, so setting them bound nothing (#93).
	removedFlags := []string{
		"listen", "bgp-asn",
		"bgp-router-id",
		"api-port", "grpc-port",
	}

	for _, flagName := range removedFlags {
		if serveCmd.Flags().Lookup(flagName) != nil {
			t.Errorf("flag %s must not exist on serve command: it configures nothing", flagName)
		}
	}
}

func TestSentinelErrorsAreDistinct(t *testing.T) {
	allErrors := []error{
		ErrMissingBGPConfig,
		ErrGatewayStartFailed,
		ErrGatewayShutdownFailed,
		ErrConfigLoadFailed,
	}

	for i := 0; i < len(allErrors); i++ {
		for j := i + 1; j < len(allErrors); j++ {
			if errors.Is(allErrors[i], allErrors[j]) {
				t.Errorf("expected %v and %v to be distinct", allErrors[i], allErrors[j])
			}
		}
	}
}

func TestInitConfig_NoConfigFile(t *testing.T) {
	origCfgFile := cfgFile
	cfgFile = ""
	defer func() { cfgFile = origCfgFile }()

	// Should not panic
	initConfig()
}

func TestInitConfig_WithConfigFile(t *testing.T) {
	origCfgFile := cfgFile
	cfgFile = "/nonexistent/config.yaml"
	defer func() { cfgFile = origCfgFile }()

	// Should not panic even with nonexistent file
	initConfig()
}

func TestExecuteWithVersion(t *testing.T) {
	rootCmd.SetArgs([]string{"version"})
	err := rootCmd.Execute()
	if err != nil {
		t.Errorf("version command should not return error, got: %v", err)
	}
}
