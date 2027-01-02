package qemu

import (
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecureBootEnroller964_ReenrollsAfterKeyRotation(t *testing.T) {
	_, config, cleanup := setupTestEnv(t)
	defer cleanup()

	enroller, err := NewSecureBootEnroller(config, logging.DefaultLogger())
	require.NoError(t, err)
	require.NoError(t, enroller.EnrollKeys(context.Background()))
	require.True(t, enroller.IsEnrolled())

	nvramPath := filepath.Join(config.NVRAMDir, "OVMF_VARS.fd")
	flagPath := filepath.Join(config.NVRAMDir, "OVMF_VARS_ENROLLED.flag")
	oldKeys := secureBootKeys964(t, config.KeysDir)
	assert.Equal(t, oldKeys, enrolledKeys964(t, nvramPath), "the first enrollment holds the original keys")

	// Controlled timestamps, all in the past: the first enrollment is dated
	// enrolledAt and the rotated keys rotatedAt, an hour later.
	enrolledAt := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	rotatedAt := enrolledAt.Add(time.Hour)
	require.NoError(t, os.Chtimes(flagPath, enrolledAt, enrolledAt))
	for _, key := range secureBootKeyFiles964 {
		path := filepath.Join(config.KeysDir, key.file)
		require.NoError(t, os.WriteFile(path, generateTestCertificate(t, "Rotated "+key.variable), 0644))
		require.NoError(t, os.Chtimes(path, rotatedAt, rotatedAt))
	}
	newKeys := secureBootKeys964(t, config.KeysDir)
	require.False(t, enroller.IsEnrolled(), "rotated keys are newer than the enrollment flag")

	require.NoError(t, enroller.EnrollKeys(context.Background()))
	enrolled := enrolledKeys964(t, nvramPath)
	assert.Equal(t, newKeys, enrolled, "re-enrollment writes the rotated keys into NVRAM")
	for variable, cert := range oldKeys {
		assert.NotEqual(t, cert, enrolled[variable], "%s still holds the pre-rotation key", variable)
	}

	flag, err := os.Stat(flagPath)
	require.NoError(t, err)
	assert.True(t, flag.ModTime().After(rotatedAt), "re-enrollment writes a flag newer than the rotated keys")
	assert.True(t, enroller.IsEnrolled(), "the rotated keys are enrolled")
}

// secureBootKeyFiles964 maps each Secure Boot key file to the NVRAM variable
// it is enrolled into.
var secureBootKeyFiles964 = []struct {
	file     string
	variable string
	guid     uefi.GUID
}{
	{"PK.crt", "PK", uefi.EFIGlobalVariable},
	{"KEK.crt", "KEK", uefi.EFIGlobalVariable},
	{"DB.crt", "db", uefi.EFIImageSecurityDatabase},
}

// secureBootKeys964 returns the DER certificate of each key file, keyed by
// the NVRAM variable it is enrolled into.
func secureBootKeys964(t *testing.T, keysDir string) map[string][]byte {
	t.Helper()
	keys := make(map[string][]byte, len(secureBootKeyFiles964))
	for _, key := range secureBootKeyFiles964 {
		data, err := os.ReadFile(filepath.Join(keysDir, key.file))
		require.NoError(t, err)
		block, _ := pem.Decode(data)
		require.NotNil(t, block, "%s is not PEM", key.file)
		keys[key.variable] = block.Bytes
	}
	return keys
}

// enrolledKeys964 reads the certificate each Secure Boot variable holds in
// the NVRAM file, keyed by variable name.
func enrolledKeys964(t *testing.T, nvramPath string) map[string][]byte {
	t.Helper()
	nvram, err := uefi.OpenNVRAM(nvramPath)
	require.NoError(t, err)
	keys := make(map[string][]byte, len(secureBootKeyFiles964))
	for _, key := range secureBootKeyFiles964 {
		variable, err := nvram.GetVariable(key.variable, key.guid)
		require.NoError(t, err, key.variable)
		lists, err := uefi.ParseSignatureLists(variable.Data)
		require.NoError(t, err, key.variable)
		require.Len(t, lists, 1, key.variable)
		require.Len(t, lists[0].Signatures, 1, key.variable)
		keys[key.variable] = lists[0].Signatures[0].Data
	}
	return keys
}

func TestSecureBootEnroller964_NVRAMFailures(t *testing.T) {
	t.Run("template missing", func(t *testing.T) {
		_, config, cleanup := setupTestEnvWithMockCerts(t)
		defer cleanup()
		enroller, err := NewSecureBootEnroller(config, logging.DefaultLogger())
		require.NoError(t, err)
		require.NoError(t, os.Remove(config.OVMFVarsPath))

		var wrapped *WrappedError
		require.ErrorAs(t, enroller.InitializeNVRAM("OVMF_VARS.fd"), &wrapped)
		assert.Equal(t, "failed to copy OVMF VARS template", wrapped.Msg)

		require.ErrorAs(t, enroller.EnrollKeys(context.Background()), &wrapped)
		assert.Equal(t, "failed to initialize NVRAM", wrapped.Msg)
	})

	t.Run("NVRAM directory is a file", func(t *testing.T) {
		_, config, cleanup := setupTestEnvWithMockCerts(t)
		defer cleanup()
		enroller, err := NewSecureBootEnroller(config, logging.DefaultLogger())
		require.NoError(t, err)
		require.NoError(t, os.RemoveAll(config.NVRAMDir))
		require.NoError(t, os.WriteFile(config.NVRAMDir, nil, 0600))

		var wrapped *WrappedError
		require.ErrorAs(t, enroller.InitializeNVRAM("OVMF_VARS.fd"), &wrapped)
		assert.Equal(t, "failed to create NVRAM directory", wrapped.Msg)

		require.ErrorAs(t, enroller.EnrollKeys(context.Background()), &wrapped)
		assert.Equal(t, "failed to create NVRAM directory", wrapped.Msg)
	})
}
