package vtpm

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
	"github.com/stretchr/testify/require"
)

// writeOVMFVarsStore writes a 4 MiB firmware volume holding an empty,
// healthy authenticated variable store, the layout the native Secure Boot
// enroller parses.
func writeOVMFVarsStore(t *testing.T, path string) {
	t.Helper()

	data := bytes.Repeat([]byte{0xFF}, 4*1024*1024)
	copy(data[0:16], make([]byte, 16))
	copy(data[16:32], uefi.FFS2GUID.Bytes())
	binary.LittleEndian.PutUint64(data[32:40], uint64(len(data)))
	copy(data[40:44], uefi.FirmwareVolumeSignature[:])
	binary.LittleEndian.PutUint32(data[44:48], 0x000F0800)
	binary.LittleEndian.PutUint16(data[48:50], 72)
	binary.LittleEndian.PutUint16(data[50:52], 0)
	binary.LittleEndian.PutUint16(data[52:54], 0)
	data[54] = 0
	data[55] = 2
	binary.LittleEndian.PutUint32(data[56:60], uint32(len(data)/0x1000))
	binary.LittleEndian.PutUint32(data[60:64], 0x1000)
	copy(data[64:72], make([]byte, 8))

	const storeOffset = 72
	copy(data[storeOffset:storeOffset+16], uefi.AuthenticatedVariableGUID.Bytes())
	binary.LittleEndian.PutUint32(data[storeOffset+16:storeOffset+20], uint32(len(data)-storeOffset))
	data[storeOffset+20] = 0x5a
	data[storeOffset+21] = 0xfe
	copy(data[storeOffset+22:storeOffset+28], make([]byte, 6))

	require.NoError(t, os.WriteFile(path, data, 0600))
}

func TestCoverage964_SetupSecureBoot(t *testing.T) {
	ctx := context.Background()
	cfg := createTestConfig(t)
	writeOVMFVarsStore(t, cfg.OVMFVars)
	service, err := NewService(cfg, logging.DefaultLogger(), nil)
	require.NoError(t, err)
	keysDir := filepath.Join(t.TempDir(), "secure-boot-keys")
	nvramPath := filepath.Join(t.TempDir(), "ovmf", "OVMF_VARS.fd")

	info, paths, err := service.setupSecureBoot(ctx, keysDir, nvramPath, "sb-964")

	require.NoError(t, err)
	for _, fingerprint := range []string{info.PKFingerprint, info.KEKFingerprint, info.DBFingerprint} {
		require.Contains(t, fingerprint, "sha256:")
	}
	require.NotEqual(t, info.PKFingerprint, info.KEKFingerprint)
	require.Equal(t, keysDir, paths.Dir)
	for _, file := range []string{paths.PKKey, paths.PKCert, paths.KEKKey, paths.KEKCert, paths.DBKey, paths.DBCert} {
		require.FileExists(t, file)
	}
}

func TestCoverage964_SetupSecureBootEnrollmentFails(t *testing.T) {
	// createTestConfig writes an OVMF vars file holding the bytes "test",
	// which is no firmware volume, so enrollment must fail.
	service, err := NewService(createTestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)

	_, _, err = service.setupSecureBoot(context.Background(), t.TempDir(), filepath.Join(t.TempDir(), "OVMF_VARS.fd"), "sb-964")

	var enrollErr ErrSecureBootEnrollmentFailed
	require.ErrorAs(t, err, &enrollErr)
}

func TestCoverage964_SetupSecureBootKeyGenFails(t *testing.T) {
	service, err := NewService(createTestConfig(t), logging.DefaultLogger(), &mockCA{})
	require.NoError(t, err)
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0600))

	_, _, err = service.setupSecureBoot(context.Background(), filepath.Join(blocker, "keys"), filepath.Join(t.TempDir(), "OVMF_VARS.fd"), "sb-964")

	var keyErr ErrSecureBootKeyGenFailed
	require.ErrorAs(t, err, &keyErr)
}
