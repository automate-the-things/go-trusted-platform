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

package firstboot

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// The tests of this file check how the TPM configuration and the PCR banks file
// of the installer are read.

func TestLoadTPMConfig(t *testing.T) {
	logger := testLogger()
	useHostRoot(t)
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	good := filepath.Join(dir, "good.yaml")
	if err := os.WriteFile(bad, []byte("tpm: [broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(good, []byte("tpm:\n  platform-pcr: 23\n  platform-srk:\n    srk-handle: 0x81000010\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	swap(t, &platformConfigPaths, []string{filepath.Join(dir, "missing.yaml"), bad})
	if _, err := loadTPMConfig(logger); !errors.Is(err, ErrNoTPMConfig) {
		t.Fatalf("err = %v, want ErrNoTPMConfig", err)
	}

	swap(t, &platformConfigPaths, []string{bad, good})
	cfg, err := loadTPMConfig(logger)
	if err != nil || cfg.PlatformPCR != 23 || cfg.PlatformSRK.SRKHandle != 0x81000010 {
		t.Fatalf("config file = %+v, %v", cfg, err)
	}

	writeHostFile(t, "/boot/efi/tpm2/pcr-banks", []byte("platform-pcr=16\nplatform-pcr-bank=sha256\nkeystore-srk-handle=0x81000002\nssrk-handle=0x81000001\n"))
	cfg, err = loadTPMConfig(logger)
	if err != nil || cfg.PlatformPCR != 16 {
		t.Fatalf("pcr-banks = %+v, %v", cfg, err)
	}
}

// TestUnmarshalTPMConfig_PlatformSRKDirectly verifies that when platform-srk
// is set directly in YAML, it is parsed correctly without needing keystore fallback.
func TestUnmarshalTPMConfig_PlatformSRKDirectly(t *testing.T) {
	yamlData := []byte(`
tpm:
  device: /dev/tpmrm0
  platform-pcr: 14
  platform-pcr-bank: sha384
  platform-srk:
    srk-handle: 0x81000003
    platform-policy: false
`)
	cfg, err := unmarshalTPMConfig(yamlData)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.PlatformPCR != 14 {
		t.Errorf("expected PlatformPCR 14, got %d", cfg.PlatformPCR)
	}
	if cfg.PlatformPCRBank != "sha384" {
		t.Errorf("expected PlatformPCRBank sha384, got %s", cfg.PlatformPCRBank)
	}
	if cfg.PlatformSRK == nil {
		t.Fatal("expected PlatformSRK to be set")
	}
	if cfg.PlatformSRK.PlatformPolicy {
		t.Error("expected PlatformPolicy to be false")
	}
}

// TestUnmarshalTPMConfig_BothKeystoreAndPlatformSRK verifies that platform-srk
// takes precedence over keystore when both are present.
func TestUnmarshalTPMConfig_BothKeystoreAndPlatformSRK(t *testing.T) {
	yamlData := []byte(`
tpm:
  device: /dev/tpmrm0
  platform-pcr: 23
  platform-srk:
    srk-handle: 0x81000010
    platform-policy: true
  keystore:
    srk-handle: 0x81000020
    platform-policy: false
`)
	cfg, err := unmarshalTPMConfig(yamlData)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.PlatformSRK == nil {
		t.Fatal("expected PlatformSRK to be set")
	}
	if cfg.PlatformSRK.SRKHandle != 0x81000010 {
		t.Errorf("expected SRKHandle 0x81000010, got 0x%08x", cfg.PlatformSRK.SRKHandle)
	}
}

// TestParsePCRBanksConfig_ValidContent verifies parsing of a valid pcr-banks file.
func TestParsePCRBanksConfig_ValidContent(t *testing.T) {
	logger := testLogger()
	tmpDir := t.TempDir()
	pcrBanksPath := filepath.Join(tmpDir, "pcr-banks")

	content := `platform-pcr=23
platform-pcr-bank=sha256
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
golden-pcrs=0,1,2,3,7
`
	if err := os.WriteFile(pcrBanksPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	cfg := parsePCRBanksConfig(pcrBanksPath, logger)
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.PlatformPCR != 23 {
		t.Errorf("expected PlatformPCR 23, got %d", cfg.PlatformPCR)
	}
	if cfg.PlatformPCRBank != "sha256" {
		t.Errorf("expected PlatformPCRBank sha256, got %s", cfg.PlatformPCRBank)
	}
	if cfg.PlatformSRK == nil {
		t.Fatal("expected PlatformSRK to be set")
	}
	if cfg.PlatformSRK.SRKHandle != 0x81000002 {
		t.Errorf("expected SRKHandle 0x81000002, got 0x%08x", cfg.PlatformSRK.SRKHandle)
	}
	if cfg.SSRK == nil {
		t.Fatal("expected SSRK to be set")
	}
	if cfg.SSRK.Handle != 0x81000001 {
		t.Errorf("expected SSRK Handle 0x81000001, got 0x%08x", cfg.SSRK.Handle)
	}
	if len(cfg.GoldenPCRs) != 5 {
		t.Errorf("expected 5 golden PCRs, got %d", len(cfg.GoldenPCRs))
	}
}

// TestParsePCRBanksConfig_MissingFile verifies nil return for missing file.
func TestParsePCRBanksConfig_MissingFile(t *testing.T) {
	logger := testLogger()
	cfg := parsePCRBanksConfig("/nonexistent/path/pcr-banks", logger)
	if cfg != nil {
		t.Error("expected nil config for missing file")
	}
}

// TestParsePCRBanksConfig_EmptyFile verifies nil return for empty file.
func TestParsePCRBanksConfig_EmptyFile(t *testing.T) {
	logger := testLogger()
	tmpDir := t.TempDir()
	pcrBanksPath := filepath.Join(tmpDir, "pcr-banks")

	if err := os.WriteFile(pcrBanksPath, []byte(""), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	cfg := parsePCRBanksConfig(pcrBanksPath, logger)
	if cfg != nil {
		t.Error("expected nil config for empty file")
	}
}

// TestParsePCRBanksConfig_OldFormat verifies nil return for old format without key=value.
func TestParsePCRBanksConfig_OldFormat(t *testing.T) {
	logger := testLogger()
	tmpDir := t.TempDir()
	pcrBanksPath := filepath.Join(tmpDir, "pcr-banks")

	if err := os.WriteFile(pcrBanksPath, []byte("sha256\n0,1,2,3,7"), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	cfg := parsePCRBanksConfig(pcrBanksPath, logger)
	if cfg != nil {
		t.Error("expected nil config for old format")
	}
}

// TestParsePCRBanksConfig_MissingRequiredFields verifies nil for incomplete config.
func TestParsePCRBanksConfig_MissingRequiredFields(t *testing.T) {
	logger := testLogger()
	tmpDir := t.TempDir()

	tests := []struct {
		name    string
		content string
	}{
		{
			"missing_platform_pcr",
			"platform-pcr-bank=sha256\nkeystore-srk-handle=0x81000002\nssrk-handle=0x81000001\n",
		},
		{
			"missing_platform_pcr_bank",
			"platform-pcr=23\nkeystore-srk-handle=0x81000002\nssrk-handle=0x81000001\n",
		},
		{
			"missing_keystore_srk_handle",
			"platform-pcr=23\nplatform-pcr-bank=sha256\nssrk-handle=0x81000001\n",
		},
		{
			"missing_ssrk_handle",
			"platform-pcr=23\nplatform-pcr-bank=sha256\nkeystore-srk-handle=0x81000002\n",
		},
		{
			"invalid_platform_pcr",
			"platform-pcr=abc\nplatform-pcr-bank=sha256\nkeystore-srk-handle=0x81000002\nssrk-handle=0x81000001\n",
		},
		{
			"invalid_keystore_srk_handle",
			"platform-pcr=23\nplatform-pcr-bank=sha256\nkeystore-srk-handle=notahex\nssrk-handle=0x81000001\n",
		},
		{
			"invalid_ssrk_handle",
			"platform-pcr=23\nplatform-pcr-bank=sha256\nkeystore-srk-handle=0x81000002\nssrk-handle=notahex\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pcrBanksPath := filepath.Join(tmpDir, "pcr-banks-"+tt.name)
			if err := os.WriteFile(pcrBanksPath, []byte(tt.content), 0644); err != nil {
				t.Fatalf("failed to write test file: %v", err)
			}
			cfg := parsePCRBanksConfig(pcrBanksPath, logger)
			if cfg != nil {
				t.Errorf("expected nil config for %s", tt.name)
			}
		})
	}
}

// TestParsePCRBanksConfig_CommentsAndBlankLines verifies comments and blanks are ignored.
func TestParsePCRBanksConfig_CommentsAndBlankLines(t *testing.T) {
	logger := testLogger()
	tmpDir := t.TempDir()
	pcrBanksPath := filepath.Join(tmpDir, "pcr-banks")

	content := `# This is a comment
platform-pcr=23

# Another comment
platform-pcr-bank=sha256

keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
`
	if err := os.WriteFile(pcrBanksPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	cfg := parsePCRBanksConfig(pcrBanksPath, logger)
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.PlatformPCR != 23 {
		t.Errorf("expected PlatformPCR 23, got %d", cfg.PlatformPCR)
	}
}

// TestParsePCRBanksConfig_DecimalHandles verifies decimal handle parsing.
func TestParsePCRBanksConfig_DecimalHandles(t *testing.T) {
	logger := testLogger()
	tmpDir := t.TempDir()
	pcrBanksPath := filepath.Join(tmpDir, "pcr-banks")

	content := `platform-pcr=23
platform-pcr-bank=sha256
keystore-srk-handle=2164260866
ssrk-handle=2164260865
`
	if err := os.WriteFile(pcrBanksPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	cfg := parsePCRBanksConfig(pcrBanksPath, logger)
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.PlatformSRK.SRKHandle != 2164260866 {
		t.Errorf("expected SRKHandle 2164260866, got %d", cfg.PlatformSRK.SRKHandle)
	}
}

// TestParsePCRBanksConfig_EmptyGoldenPCRs verifies empty golden-pcrs handling.
func TestParsePCRBanksConfig_EmptyGoldenPCRs(t *testing.T) {
	logger := testLogger()
	tmpDir := t.TempDir()
	pcrBanksPath := filepath.Join(tmpDir, "pcr-banks")

	content := `platform-pcr=23
platform-pcr-bank=sha256
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
golden-pcrs=
`
	if err := os.WriteFile(pcrBanksPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	cfg := parsePCRBanksConfig(pcrBanksPath, logger)
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if len(cfg.GoldenPCRs) != 0 {
		t.Errorf("expected 0 golden PCRs, got %d", len(cfg.GoldenPCRs))
	}
}

// TestParsePCRBanksConfig_NoGoldenPCRs verifies config without golden-pcrs key.
func TestParsePCRBanksConfig_NoGoldenPCRs(t *testing.T) {
	logger := testLogger()
	tmpDir := t.TempDir()
	pcrBanksPath := filepath.Join(tmpDir, "pcr-banks")

	content := `platform-pcr=23
platform-pcr-bank=sha256
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
`
	if err := os.WriteFile(pcrBanksPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	cfg := parsePCRBanksConfig(pcrBanksPath, logger)
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if len(cfg.GoldenPCRs) != 0 {
		t.Errorf("expected 0 golden PCRs, got %d", len(cfg.GoldenPCRs))
	}
}

// TestParsePCRBanksConfig_KeystorePlatformPolicy verifies the parent
// authorization mode is read from pcr-banks, never assumed (#52): absent
// defaults to false — the strategy seal path's default — and explicit
// values are honored.
func TestParsePCRBanksConfig_KeystorePlatformPolicy(t *testing.T) {
	logger := testLogger()
	base := `platform-pcr=23
platform-pcr-bank=sha256
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
`
	cases := []struct {
		name string
		line string
		want bool
	}{
		{"absent defaults to false", "", false},
		{"explicit true", "keystore-platform-policy=true\n", true},
		{"explicit false", "keystore-platform-policy=false\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcrBanksPath := filepath.Join(t.TempDir(), "pcr-banks")
			if err := os.WriteFile(pcrBanksPath, []byte(base+tc.line), 0644); err != nil {
				t.Fatalf("failed to write test file: %v", err)
			}
			cfg := parsePCRBanksConfig(pcrBanksPath, logger)
			if cfg == nil {
				t.Fatal("expected non-nil config")
			}
			if cfg.PlatformSRK.PlatformPolicy != tc.want {
				t.Errorf("PlatformPolicy = %v, want %v", cfg.PlatformSRK.PlatformPolicy, tc.want)
			}
		})
	}
}

// TestParsePCRBanksConfig_DefaultFields verifies EK/IAK/IDevID defaults.
func TestParsePCRBanksConfig_DefaultFields(t *testing.T) {
	logger := testLogger()
	tmpDir := t.TempDir()
	pcrBanksPath := filepath.Join(tmpDir, "pcr-banks")

	content := `platform-pcr=23
platform-pcr-bank=sha256
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
`
	if err := os.WriteFile(pcrBanksPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	cfg := parsePCRBanksConfig(pcrBanksPath, logger)
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}

	defaultCfg := xkmssdk.DefaultTPMConfig
	if cfg.Hash != defaultCfg.Hash {
		t.Errorf("expected Hash %s, got %s", defaultCfg.Hash, cfg.Hash)
	}
	if cfg.EK == nil {
		t.Error("expected EK to be set from defaults")
	}
}
