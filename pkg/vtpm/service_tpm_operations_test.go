package vtpm

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/swtpm"
	"github.com/stretchr/testify/require"
)

// newServiceWithInstance returns a service holding one running instance
// backed by the simulator. The swtpm handle is a zero value: it reports not
// running and its Stop fails with swtpm.ErrNotRunning.
func newServiceWithInstance(t *testing.T, bundleID string) (*Service, *TPMOperations) {
	t.Helper()

	service, err := NewService(createTestConfig(t), logging.DefaultLogger(), &mockCA{})
	require.NoError(t, err)
	writeBundleManifest(t, service.config, bundleID)
	ops, socketPath := newSocketTPMOperations(t)
	service.mu.Lock()
	service.instances[bundleID] = &runningInstance{swtpm: &swtpm.SWTPM{}, socketPath: socketPath, tpmOps: ops}
	service.mu.Unlock()
	return service, ops
}

func TestCoverage964_ServiceTPMOperations(t *testing.T) {
	ctx := tenantCtx()
	service, _ := newServiceWithInstance(t, "bundle-964")

	quote, err := service.Quote(ctx, "bundle-964", []byte("nonce"), []int{0})
	require.NoError(t, err)
	require.Equal(t, "SHA256", quote.HashAlgorithm)

	before, err := service.ReadPCR(ctx, "bundle-964", 16)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("event"))
	require.NoError(t, service.ExtendPCR(ctx, "bundle-964", 16, digest[:]))
	after, err := service.ReadPCR(ctx, "bundle-964", 16)
	require.NoError(t, err)
	require.NotEqual(t, before, after)

	blob, err := service.Seal(ctx, "bundle-964", []byte("payload"), &SealOptions{AuthValue: "pw"})
	require.NoError(t, err)
	plain, err := service.Unseal(ctx, "bundle-964", blob, "pw")
	require.NoError(t, err)
	require.Equal(t, []byte("payload"), plain)

	require.False(t, service.IsRunning("bundle-964"), "a zero swtpm handle is not running")
}

func TestCoverage964_ServiceTPMOperationsAfterClose(t *testing.T) {
	ctx := tenantCtx()
	service, err := NewService(createTestConfig(t), logging.DefaultLogger(), &mockCA{})
	require.NoError(t, err)
	writeBundleManifest(t, service.config, "bundle-964")
	ops, socketPath, hangUp := newHangUpTPMOperations(t)
	service.instances["bundle-964"] = &runningInstance{swtpm: &swtpm.SWTPM{}, socketPath: socketPath, tpmOps: ops}
	blob, err := service.Seal(ctx, "bundle-964", []byte("payload"), nil)
	require.NoError(t, err)
	hangUp()

	_, err = service.Quote(ctx, "bundle-964", []byte("nonce"), []int{0})
	var quoteFailed ErrTPMQuoteFailed
	require.True(t, errors.As(err, &quoteFailed), "got %v", err)

	err = service.ExtendPCR(ctx, "bundle-964", 3, make([]byte, sha256.Size))
	var extendFailed ErrPCRExtendFailed
	require.True(t, errors.As(err, &extendFailed), "got %v", err)

	_, err = service.Seal(ctx, "bundle-964", []byte("payload"), nil)
	var sealFailed ErrTPMSealFailed
	require.True(t, errors.As(err, &sealFailed), "got %v", err)

	_, err = service.Unseal(ctx, "bundle-964", blob, "")
	var unsealFailed ErrTPMUnsealFailed
	require.True(t, errors.As(err, &unsealFailed), "got %v", err)
}

func TestCoverage964_ExtendPCRRejectsEmptyData(t *testing.T) {
	service, _ := newServiceWithInstance(t, "pcr-964")

	err := service.ExtendPCR(tenantCtx(), "pcr-964", 16, nil)

	var extendErr ErrPCRExtendFailed
	require.ErrorAs(t, err, &extendErr)
	require.Equal(t, 16, extendErr.PCRIndex)
}
