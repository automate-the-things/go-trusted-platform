package commands

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	platforminitrd "github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSrkHandleHex(t *testing.T) {
	tests := []struct {
		name     string
		input    interface{}
		expected string
	}{
		{"nil", nil, "none"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := srkHandleHex(nil)
			if result != "none" {
				t.Errorf("expected 'none' for nil input, got %s", result)
			}
		})
	}
	_ = tests
}

func TestSsrkHandleHex(t *testing.T) {
	result := ssrkHandleHex(nil)
	if result != "none" {
		t.Errorf("expected 'none' for nil input, got %s", result)
	}
}

func TestDecodePlatformTPMConfig(t *testing.T) {
	logger := logging.DefaultLogger()
	// A kms:// reference elsewhere in the document must not stop the tpm
	// section from decoding (#778).
	doc := []byte("tpm:\n  platform-pcr: 23\ncertificate-authority:\n  identity:\n    - keys:\n        - password: \"kms://ca/root/keys/0/password?ensure=true\"\n")
	got := decodePlatformTPMConfig(doc, "/etc/trusted-platform/config.yaml", logger)
	if got == nil || got.PlatformPCR != 23 {
		t.Fatalf("tpm config = %+v", got)
	}
}

func TestDecodePlatformTPMConfig_Invalid(t *testing.T) {
	logger := logging.DefaultLogger()
	if got := decodePlatformTPMConfig([]byte("tpm: [unterminated\n"), "bad.yaml", logger); got != nil {
		t.Errorf("malformed candidate = %+v, want nil", got)
	}
	if got := decodePlatformTPMConfig([]byte("other: 1\n"), "none.yaml", logger); got != nil {
		t.Errorf("candidate without tpm = %+v, want nil", got)
	}
}

func TestParsePCRBanksConfig_NonexistentFile(t *testing.T) {
	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig("/nonexistent/path", logger)
	if result != nil {
		t.Error("expected nil for nonexistent file")
	}
}

func TestParsePCRBanksConfig_EmptyFile(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	if err := os.WriteFile(pcrFile, []byte(""), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result != nil {
		t.Error("expected nil for empty file")
	}
}

func TestParsePCRBanksConfig_OldFormat(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	// Old format without key=value pairs
	content := "sha256\n0,7,9\n"
	if err := os.WriteFile(pcrFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result != nil {
		t.Error("expected nil for old format (no equals sign)")
	}
}

func TestParsePCRBanksConfig_ValidConfig(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	content := `seal-pcrs=0,7,9
platform-pcr=23
platform-pcr-bank=sha256
golden-pcrs=0,7,9,10
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
`
	if err := os.WriteFile(pcrFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result == nil {
		t.Fatal("expected non-nil config for valid file")
	}
	if result.PlatformPCR != 23 {
		t.Errorf("expected PlatformPCR 23, got %d", result.PlatformPCR)
	}
	if result.PlatformPCRBank != "sha256" {
		t.Errorf("expected PlatformPCRBank sha256, got %s", result.PlatformPCRBank)
	}
	if result.PlatformSRK == nil {
		t.Fatal("expected PlatformSRK to be set")
	}
	if result.PlatformSRK.SRKHandle != 0x81000002 {
		t.Errorf("expected SRK handle 0x81000002, got 0x%08x", result.PlatformSRK.SRKHandle)
	}
	if result.SSRK == nil {
		t.Fatal("expected SSRK to be set")
	}
	if result.SSRK.Handle != 0x81000001 {
		t.Errorf("expected SSRK handle 0x81000001, got 0x%08x", result.SSRK.Handle)
	}
}

func TestParsePCRBanksConfig_MissingPlatformPCR(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	content := `platform-pcr-bank=sha256
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
`
	if err := os.WriteFile(pcrFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result != nil {
		t.Error("expected nil when platform-pcr is missing")
	}
}

func TestParsePCRBanksConfig_MissingPlatformPCRBank(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	content := `platform-pcr=23
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
`
	if err := os.WriteFile(pcrFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result != nil {
		t.Error("expected nil when platform-pcr-bank is missing")
	}
}

func TestParsePCRBanksConfig_MissingKeystoreSRKHandle(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	content := `platform-pcr=23
platform-pcr-bank=sha256
ssrk-handle=0x81000001
`
	if err := os.WriteFile(pcrFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result != nil {
		t.Error("expected nil when keystore-srk-handle is missing")
	}
}

func TestParsePCRBanksConfig_MissingSSRKHandle(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	content := `platform-pcr=23
platform-pcr-bank=sha256
keystore-srk-handle=0x81000002
`
	if err := os.WriteFile(pcrFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result != nil {
		t.Error("expected nil when ssrk-handle is missing")
	}
}

func TestParsePCRBanksConfig_InvalidPlatformPCR(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	content := `platform-pcr=abc
platform-pcr-bank=sha256
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
`
	if err := os.WriteFile(pcrFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result != nil {
		t.Error("expected nil for invalid platform-pcr")
	}
}

func TestParsePCRBanksConfig_DecimalHandles(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	content := `platform-pcr=23
platform-pcr-bank=sha256
keystore-srk-handle=2164260866
ssrk-handle=2164260865
`
	if err := os.WriteFile(pcrFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result == nil {
		t.Fatal("expected non-nil config for decimal handles")
	}
	if result.PlatformSRK.SRKHandle != 2164260866 {
		t.Errorf("unexpected SRK handle: %d", result.PlatformSRK.SRKHandle)
	}
}

func TestParsePCRBanksConfig_WithComments(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	content := `# Platform PCR configuration
platform-pcr=23
platform-pcr-bank=sha256

# Handles
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
`
	if err := os.WriteFile(pcrFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result == nil {
		t.Fatal("expected non-nil config when comments are present")
	}
	if result.PlatformPCR != 23 {
		t.Errorf("expected PlatformPCR 23, got %d", result.PlatformPCR)
	}
}

func TestParsePCRBanksConfig_GoldenPCRs(t *testing.T) {
	tmpDir := t.TempDir()
	pcrFile := filepath.Join(tmpDir, "pcr-banks")
	content := `platform-pcr=23
platform-pcr-bank=sha256
golden-pcrs=0,7,9,10
keystore-srk-handle=0x81000002
ssrk-handle=0x81000001
`
	if err := os.WriteFile(pcrFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	logger := logging.DefaultLogger()
	result := parsePCRBanksConfig(pcrFile, logger)
	if result == nil {
		t.Fatal("expected non-nil config")
	}
	if len(result.GoldenPCRs) != 4 {
		t.Errorf("expected 4 golden PCRs, got %d", len(result.GoldenPCRs))
	}
}

// TestParsePCRBanksConfig_KeystorePlatformPolicy asserts the parent
// authorization mode is read from pcr-banks and never assumed (#52): the
// unseal must replay the mode the seal actually used, and an absent key
// defaults to false — the seal side's own default.
func TestParsePCRBanksConfig_KeystorePlatformPolicy(t *testing.T) {
	base := `seal-pcrs=0,7,9
platform-pcr=23
platform-pcr-bank=sha256
golden-pcrs=7,9
keystore-srk-handle=0x81000001
ssrk-handle=0x81000001
`
	cases := []struct {
		name    string
		line    string
		want    bool
		wantNil bool
	}{
		{"explicit false", "keystore-platform-policy=false\n", false, false},
		{"explicit true", "keystore-platform-policy=true\n", true, false},
		{"absent defaults to false (seal-side default)", "", false, false},
		{"invalid value rejects the file", "keystore-platform-policy=maybe\n", false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcrFile := filepath.Join(t.TempDir(), "pcr-banks")
			if err := os.WriteFile(pcrFile, []byte(base+tc.line), 0644); err != nil {
				t.Fatalf("write: %v", err)
			}
			result := parsePCRBanksConfig(pcrFile, logging.DefaultLogger())
			if tc.wantNil {
				if result != nil {
					t.Fatal("expected nil config for invalid keystore-platform-policy")
				}
				return
			}
			if result == nil {
				t.Fatal("expected non-nil config")
			}
			if result.PlatformSRK.PlatformPolicy != tc.want {
				t.Errorf("PlatformPolicy = %v, want %v", result.PlatformSRK.PlatformPolicy, tc.want)
			}
		})
	}
}

func TestHandleHexFormatsHandles(t *testing.T) {
	assert.Equal(t, "0x81000001", srkHandleHex(&xkmssdk.PlatformSRKConfig{SRKHandle: 0x81000001}))
	assert.Equal(t, "none", srkHandleHex(nil))
	assert.Equal(t, "0x81000002", ssrkHandleHex(&xkmssdk.SRKConfig{Handle: 0x81000002}))
	assert.Equal(t, "none", ssrkHandleHex(nil))
}

// CreateManager never falls back to a default TPM configuration: whichever
// source names the TPM device, a host without pcr-banks or a platform
// config is a fatal, typed error before any TPM is opened.
func TestCreateManager_NoTPMConfigurationIsFatal(t *testing.T) {
	tests := []struct {
		name    string
		tcti    string
		tpmPath string
	}{
		{name: "explicit device path", tpmPath: "/nonexistent/tpm0"},
		{name: "TCTI device prefix", tcti: "device:/nonexistent/tpm0", tpmPath: "/dev/tpmrm0"},
		{name: "TCTI swtpm socket", tcti: "swtpm:host=localhost,port=2321", tpmPath: ""},
		{name: "TCTI bare device path", tcti: "/nonexistent/tpmrm0", tpmPath: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withHostSeams(t)
			_, params := withFakeTPM(t)
			t.Setenv("TPM2TOOLS_TCTI", tt.tcti)
			config := &platforminitrd.Config{XKMSPath: t.TempDir()}

			manager, err := CreateManager(context.Background(), logging.DefaultLogger(), config, tt.tpmPath)
			assert.Nil(t, manager)
			var msgErr *MessageError
			require.ErrorAs(t, err, &msgErr)
			assert.True(t, strings.HasPrefix(msgErr.Msg, "FATAL: no TPM configuration found"), msgErr.Msg)
			assert.Nil(t, *params, "the missing-configuration guard must stop before the TPM is opened")
		})
	}
}
