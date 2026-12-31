package vtpm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/go-tpm/tpm2/transport"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"

	"github.com/stretchr/testify/require"
)

// newSocketTPMOperations opens TPMOperations against an in-memory simulator
// served on a unix socket and provisions it, as Start does for a real swtpm.
func newSocketTPMOperations(t *testing.T) (*TPMOperations, string) {
	t.Helper()

	socketPath := serveSimulatorOnSocket(t)
	ops, err := NewTPMOperations(socketPath, t.TempDir(), EKAlgorithmRSA, "vm-964", nil)
	require.NoError(t, err)
	require.NoError(t, ops.ProvisionIfNew())
	t.Cleanup(func() {
		if err := ops.Close(); err != nil {
			t.Logf("close TPM operations: %v", err)
		}
	})
	return ops, socketPath
}

// newHangUpTPMOperations returns provisioned TPMOperations on a simulator
// socket together with a hangUp function that drops the connection, after
// which every TPM command fails. The simulator is process-wide, so a test
// using this helper must not open another one.
func newHangUpTPMOperations(t *testing.T) (*TPMOperations, string, func()) {
	t.Helper()

	tpm := transport.FromReadWriter(newSimulator(t))
	socketPath := filepath.Join(shortSocketDir(t), "swtpm.sock")
	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)

	// The socket transport dials once per command, so serve every
	// connection until the listener closes.
	var (
		mu      sync.Mutex
		current net.Conn
		served  sync.WaitGroup
	)
	served.Add(1)
	go func() {
		defer served.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			current = conn
			mu.Unlock()
			serveTPMConnection(t, tpm, conn)
		}
	}()
	var once sync.Once
	hangUp := func() {
		once.Do(func() {
			require.NoError(t, listener.Close())
			mu.Lock()
			if current != nil {
				// The connection may already be closed by the client.
				if err := current.Close(); err != nil {
					t.Logf("close TPM connection: %v", err)
				}
			}
			mu.Unlock()
			served.Wait()
		})
	}
	t.Cleanup(hangUp)

	ops, err := NewTPMOperations(socketPath, t.TempDir(), EKAlgorithmRSA, "vm-964", nil)
	require.NoError(t, err)
	require.NoError(t, ops.ProvisionIfNew())
	return ops, socketPath, hangUp
}

// serveTPMConnection answers TPM commands on conn until the client closes it.
func serveTPMConnection(t *testing.T, tpm transport.TPM, conn net.Conn) {
	defer func() {
		if err := conn.Close(); err != nil {
			t.Logf("close TPM connection: %v", err)
		}
	}()
	for {
		command, err := readTPMCommand(conn)
		if err != nil {
			return
		}
		response, err := tpm.Send(command)
		if err != nil {
			return
		}
		if _, err := conn.Write(response); err != nil {
			return
		}
	}
}

func TestCoverage964_TPMOperationsPCRs(t *testing.T) {
	ops, _ := newSocketTPMOperations(t)
	require.NotNil(t, ops.TPM())

	before, err := ops.ReadPCR(16)
	require.NoError(t, err)
	require.Len(t, before, sha256.Size)

	digest := sha256.Sum256([]byte("measurement"))
	require.NoError(t, ops.ExtendPCR(16, digest[:]))

	after, err := ops.ReadPCR(16)
	require.NoError(t, err)
	require.NotEqual(t, before, after, "extending a PCR must change its value")

	values, err := ops.ReadPCRs([]int{0, 16})
	require.NoError(t, err)
	require.Equal(t, after, values[16])
	require.Len(t, values[0], sha256.Size)
}

func TestCoverage964_TPMOperationsQuote(t *testing.T) {
	ops, _ := newSocketTPMOperations(t)

	result, err := ops.Quote([]byte("nonce-964"), []int{0, 7})
	require.NoError(t, err)
	require.Equal(t, "SHA256", result.HashAlgorithm)
	require.NotEmpty(t, result.Quote)
	require.NotEmpty(t, result.Signature)
	require.True(t, bytes.Contains(result.Quote, []byte("nonce-964")), "the quote must carry the nonce")
}

func TestCoverage964_TPMOperationsSealUnseal(t *testing.T) {
	tests := []struct {
		name      string
		pcrs      []int
		authValue string
	}{
		{"password", nil, "s3cret"},
		{"pcr policy", []int{0, 7}, ""},
		{"pcr policy and password", []int{0, 7}, "s3cret"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			ops, _ := newSocketTPMOperations(t)

			sealed, err := ops.Seal(ctx, []byte("secret-964"), tt.pcrs, tt.authValue)
			require.NoError(t, err)

			plain, err := ops.Unseal(ctx, sealed, tt.authValue)
			require.NoError(t, err)
			require.Equal(t, []byte("secret-964"), plain)
		})
	}

	t.Run("no policy and no password is refused", func(t *testing.T) {
		ops, _ := newSocketTPMOperations(t)
		_, err := ops.Seal(context.Background(), []byte("secret-964"), nil, "")
		var unprotected ErrSealUnprotected
		require.True(t, errors.As(err, &unprotected), "got %v", err)
	})
}

func TestCoverage964_TPMOperationsUnsealRejectsWrongPassword(t *testing.T) {
	for _, attempt := range []struct {
		name      string
		authValue string
	}{
		{"wrong password", "not-the-secret"},
		{"missing password", ""},
	} {
		t.Run(attempt.name, func(t *testing.T) {
			ctx := context.Background()
			ops, _ := newSocketTPMOperations(t)

			sealed, err := ops.Seal(ctx, []byte("secret-964"), nil, "s3cret")
			require.NoError(t, err)

			plain, err := ops.Unseal(ctx, sealed, attempt.authValue)
			require.Error(t, err)
			require.Nil(t, plain)
		})
	}
}

func TestCoverage964_TPMOperationsUnsealRejectsChangedPCR(t *testing.T) {
	ctx := context.Background()
	ops, _ := newSocketTPMOperations(t)

	sealed, err := ops.Seal(ctx, []byte("secret-964"), []int{0, 7}, "")
	require.NoError(t, err)

	digest := sha256.Sum256([]byte("measured-state-change"))
	require.NoError(t, ops.ExtendPCR(7, digest[:]))

	plain, err := ops.Unseal(ctx, sealed, "")
	require.Error(t, err)
	require.Nil(t, plain)
}

func TestCoverage964_TPMOperationsPCRPasswordSealRejectsWrongPassword(t *testing.T) {
	ctx := context.Background()
	ops, _ := newSocketTPMOperations(t)

	sealed, err := ops.Seal(ctx, []byte("secret-964"), []int{0, 7}, "s3cret")
	require.NoError(t, err)

	for _, attempt := range []struct {
		name      string
		authValue string
	}{
		{"wrong password", "not-the-secret"},
		{"missing password", ""},
	} {
		t.Run(attempt.name, func(t *testing.T) {
			plain, err := ops.Unseal(ctx, sealed, attempt.authValue)
			require.Error(t, err)
			require.Nil(t, plain)
		})
	}

	plain, err := ops.Unseal(ctx, sealed, "s3cret")
	require.NoError(t, err, "a refused unseal must not spend the sealed object")
	require.Equal(t, []byte("secret-964"), plain)
}

func TestCoverage964_TPMOperationsPCRPasswordSealRejectsChangedPCR(t *testing.T) {
	ctx := context.Background()
	ops, _ := newSocketTPMOperations(t)

	sealed, err := ops.Seal(ctx, []byte("secret-964"), []int{0, 7}, "s3cret")
	require.NoError(t, err)

	digest := sha256.Sum256([]byte("measured-state-change"))
	require.NoError(t, ops.ExtendPCR(7, digest[:]))

	plain, err := ops.Unseal(ctx, sealed, "s3cret")
	require.Error(t, err)
	require.Nil(t, plain)
}

func TestCoverage964_TPMOperationsInjectNilCertificate(t *testing.T) {
	ops, _ := newSocketTPMOperations(t)

	err := ops.InjectEKCertificate(nil)

	var injectFailed ErrEKCertInjectionFailed
	require.True(t, errors.As(err, &injectFailed), "got %v", err)
	require.ErrorContains(t, err, "certificate cannot be nil")
}

func TestCoverage964_NewTPMOperationsErrors(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocked, []byte("x"), 0o600))

	tests := []struct {
		name       string
		socketPath string
		sealedDir  string
	}{
		{"missing socket", filepath.Join(t.TempDir(), "missing.sock"), t.TempDir()},
		{"sealed dir is a file", serveSimulatorOnSocket(t), filepath.Join(blocked, "sealed")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ops, err := NewTPMOperations(tt.socketPath, tt.sealedDir, EKAlgorithmRSA, "vm-964", nil)

			require.Nil(t, ops)
			var connectionFailed ErrTPMConnectionFailed
			require.True(t, errors.As(err, &connectionFailed), "got %v", err)
			require.Equal(t, tt.socketPath, connectionFailed.SocketPath)
		})
	}
}

func TestCoverage964_TPMOperationsAfterHangUp(t *testing.T) {
	ops, _, hangUp := newHangUpTPMOperations(t)
	cert := newTestEKCertificate(t, 0)
	hangUp()

	var injectErr ErrEKCertInjectionFailed
	require.ErrorAs(t, ops.Provision(""), &injectErr)
	_, err := ops.GetEKPublicKey()
	require.ErrorAs(t, err, &injectErr)
	require.ErrorAs(t, ops.InjectEKCertificate(cert), &injectErr)
	require.NoError(t, (&TPMOperations{}).Close(), "closing operations without a TPM is a no-op")
}

func TestCoverage964_SealUnsealAfterHangUp(t *testing.T) {
	ctx := context.Background()
	ops, _, hangUp := newHangUpTPMOperations(t)
	hangUp()

	// Both need the SSRK as parent, which can no longer be read.
	var wrapped *WrappedError
	sealed, err := ops.Seal(ctx, []byte("secret"), []int{7}, "pin")
	require.ErrorAs(t, err, &wrapped)
	require.Equal(t, "failed to get SSRK attributes", wrapped.Msg)
	require.Nil(t, sealed)

	plain, err := ops.Unseal(ctx, &xkmssdk.SealedData{}, "pin")
	require.ErrorAs(t, err, &wrapped)
	require.Equal(t, "failed to get SSRK attributes", wrapped.Msg)
	require.Nil(t, plain)
}
