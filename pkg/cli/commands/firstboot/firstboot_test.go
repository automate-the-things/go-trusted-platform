package firstboot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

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
	if cmd.Use != "firstboot" {
		t.Errorf("expected Use 'firstboot', got %s", cmd.Use)
	}
	if cmd.Short == "" {
		t.Error("Short description should not be empty")
	}
	if cmd.Long == "" {
		t.Error("Long description should not be empty")
	}
	if cmd.RunE == nil {
		t.Error("RunE should not be nil")
	}
}

func TestNewCommandFlags(t *testing.T) {
	cmd := NewCommand(testGetFlags())

	expectedFlags := []string{
		"luks-device", "tpm-auto-unseal", "tpm-only",
		"swtpm-state-dir", "efi-mount", "pcrs",
		"config", "fips", "verbose", "debug",
		"platform-dir", "config-dir", "log-dir",
		"ca-dir", "tpm-path", "xkms-dir",
	}

	for _, flagName := range expectedFlags {
		flag := cmd.Flags().Lookup(flagName)
		if flag == nil {
			t.Errorf("flag %s should exist", flagName)
		}
	}
}

func TestNewCommandFlagDefaults(t *testing.T) {
	cmd := NewCommand(testGetFlags())

	// Check some key default values
	tpmAutoUnseal := cmd.Flags().Lookup("tpm-auto-unseal")
	if tpmAutoUnseal != nil && tpmAutoUnseal.DefValue != "true" {
		t.Errorf("expected tpm-auto-unseal default 'true', got %s", tpmAutoUnseal.DefValue)
	}

	tpmOnly := cmd.Flags().Lookup("tpm-only")
	if tpmOnly != nil && tpmOnly.DefValue != "false" {
		t.Errorf("expected tpm-only default 'false', got %s", tpmOnly.DefValue)
	}

	swtpmDir := cmd.Flags().Lookup("swtpm-state-dir")
	if swtpmDir != nil && swtpmDir.DefValue != "/var/lib/swtpm" {
		t.Errorf("expected swtpm-state-dir default '/var/lib/swtpm', got %s", swtpmDir.DefValue)
	}

	efiMount := cmd.Flags().Lookup("efi-mount")
	if efiMount != nil && efiMount.DefValue != "/boot/efi" {
		t.Errorf("expected efi-mount default '/boot/efi', got %s", efiMount.DefValue)
	}
}

func TestNewCommandExample(t *testing.T) {
	cmd := NewCommand(testGetFlags())
	if cmd.Example == "" {
		t.Error("Example should not be empty")
	}
}

func TestConvertToUintSlice(t *testing.T) {
	tests := []struct {
		name     string
		input    []int
		expected []uint
	}{
		{"empty", []int{}, []uint{}},
		{"single", []int{7}, []uint{7}},
		{"multiple", []int{0, 1, 7, 9}, []uint{0, 1, 7, 9}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := convertToUintSlice(tt.input)
			if len(result) != len(tt.expected) {
				t.Fatalf("expected len %d, got %d", len(tt.expected), len(result))
			}
			for i, v := range tt.expected {
				if result[i] != v {
					t.Errorf("result[%d] = %d, want %d", i, result[i], v)
				}
			}
		})
	}
}

func TestConvertToUintSliceNil(t *testing.T) {
	result := convertToUintSlice(nil)
	if len(result) != 0 {
		t.Errorf("expected empty slice for nil input, got %v", result)
	}
}

func TestInitializeLogger(t *testing.T) {
	tests := []struct {
		name    string
		verbose bool
		debug   bool
	}{
		{"default", false, false},
		{"verbose", true, false},
		{"debug", false, true},
		{"verbose and debug", true, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := initializeLogger(tt.verbose, tt.debug)
			if logger == nil {
				t.Fatal("logger should not be nil")
			}
		})
	}
}

func TestLoadPCRsFromConfig_NoConfigFiles(t *testing.T) {
	// Override package vars to point to nonexistent paths
	origConfig := firstbootConfig
	origConfigDir := firstbootConfigDir
	firstbootConfig = "/nonexistent/config.yaml"
	firstbootConfigDir = "/nonexistent"
	defer func() {
		firstbootConfig = origConfig
		firstbootConfigDir = origConfigDir
	}()

	logger := initializeLogger(false, false)
	_, err := loadPCRsFromConfig(logger)
	if err == nil {
		t.Error("expected error when no config files exist")
	}
}

// withConfigFile points the package config flags at a temp file holding
// content and restores them when the test ends. The explicit --config path
// is the first candidate loadPCRsFromConfig stats, so the host's
// /etc/trusted-platform and /boot/efi files are never consulted.
func withConfigFile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	origConfig, origConfigDir := firstbootConfig, firstbootConfigDir
	firstbootConfig, firstbootConfigDir = path, dir
	t.Cleanup(func() {
		firstbootConfig, firstbootConfigDir = origConfig, origConfigDir
	})
	return path
}

func TestLoadPCRsFromConfig_SealPCRKeys(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    []uint
	}{
		{
			name:    "root seal-pcrs",
			content: "seal-pcrs: [0, 7]\n",
			want:    []uint{0, 7},
		},
		{
			name:    "tpm.seal-pcrs",
			content: "tpm:\n  seal-pcrs: [4, 9, 11]\n",
			want:    []uint{4, 9, 11},
		},
		{
			name:    "installer.seal-pcrs",
			content: "installer:\n  seal-pcrs: [7]\n",
			want:    []uint{7},
		},
		{
			name:    "root wins over tpm",
			content: "seal-pcrs: [1]\ntpm:\n  seal-pcrs: [2]\n",
			want:    []uint{1},
		},
		{
			name:    "tpm wins over installer",
			content: "tpm:\n  seal-pcrs: [2]\ninstaller:\n  seal-pcrs: [3]\n",
			want:    []uint{2},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withConfigFile(t, tt.content)
			got, err := loadPCRsFromConfig(initializeLogger(false, false))
			if err != nil {
				t.Fatalf("loadPCRsFromConfig: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("pcrs = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLoadPCRsFromConfig_Errors(t *testing.T) {
	t.Run("seal-pcrs absent", func(t *testing.T) {
		withConfigFile(t, "tpm:\n  device: /dev/tpmrm0\n")
		pcrs, err := loadPCRsFromConfig(initializeLogger(false, false))
		var msgErr *MessageError
		if !errors.As(err, &msgErr) {
			t.Fatalf("err = %v (%T), want *MessageError", err, err)
		}
		if msgErr.Msg != "seal-pcrs not found in config" {
			t.Fatalf("Msg = %q", msgErr.Msg)
		}
		if pcrs != nil {
			t.Fatalf("pcrs = %v, want nil", pcrs)
		}
	})

	t.Run("unparseable yaml", func(t *testing.T) {
		withConfigFile(t, "seal-pcrs: [0, 7\n  : :\n")
		pcrs, err := loadPCRsFromConfig(initializeLogger(false, false))
		var wrapped *WrappedError
		if !errors.As(err, &wrapped) {
			t.Fatalf("err = %v (%T), want *WrappedError", err, err)
		}
		if wrapped.Msg != "failed to read config" || wrapped.Err == nil {
			t.Fatalf("wrapped = %+v", wrapped)
		}
		if pcrs != nil {
			t.Fatalf("pcrs = %v, want nil", pcrs)
		}
	})
}

// TestRunFirstboot_RefusesWithoutPCRSelection covers the guard before the
// executor is built: with no --pcrs and no seal-pcrs in the config (missing
// key or unreadable file), runFirstboot refuses with a typed error rather
// than sealing to an empty PCR policy.
func TestRunFirstboot_RefusesWithoutPCRSelection(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "config without seal-pcrs", content: "tpm:\n  device: /dev/tpmrm0\n"},
		{name: "unparseable config", content: "seal-pcrs: [0, 7\n  : :\n"},
		{name: "empty seal-pcrs", content: "seal-pcrs: []\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withConfigFile(t, tt.content)
			origPCRs := firstbootPCRSelection
			firstbootPCRSelection = nil
			t.Cleanup(func() { firstbootPCRSelection = origPCRs })

			err := runFirstboot(context.Background())
			var msgErr *MessageError
			if !errors.As(err, &msgErr) {
				t.Fatalf("err = %v (%T), want *MessageError", err, err)
			}
			want := "no PCR selection provided - use --pcrs flag or configure seal-pcrs in config.yaml"
			if msgErr.Msg != want {
				t.Fatalf("Msg = %q, want %q", msgErr.Msg, want)
			}
		})
	}
}

// TestNewCommand_RunEReachesPCRGuard drives the command through cobra: the
// --config flag lands in the package state runFirstboot reads, and the
// PCR-selection refusal surfaces as the command's error.
func TestNewCommand_RunEReachesPCRGuard(t *testing.T) {
	path := withConfigFile(t, "tpm:\n  device: /dev/tpmrm0\n")
	origPCRs := firstbootPCRSelection
	t.Cleanup(func() { firstbootPCRSelection = origPCRs })

	cmd := NewCommand(testGetFlags())
	cmd.SetArgs([]string{"--config", path, "--config-dir", filepath.Dir(path)})
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true

	err := cmd.ExecuteContext(context.Background())
	var msgErr *MessageError
	if !errors.As(err, &msgErr) {
		t.Fatalf("err = %v (%T), want *MessageError", err, err)
	}
	if firstbootConfig != path {
		t.Fatalf("firstbootConfig = %q, want %q", firstbootConfig, path)
	}
}
