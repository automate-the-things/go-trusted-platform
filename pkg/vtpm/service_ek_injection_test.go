package vtpm

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/require"
)

func TestCoverage964_InjectEKCertificate(t *testing.T) {
	ctx := context.Background()
	service, err := NewService(createTestConfig(t), logging.DefaultLogger(), &mockCA{})
	require.NoError(t, err)
	socketPath := serveSimulatorOnSocket(t)

	info, err := service.injectEKCertificate(ctx, socketPath, t.TempDir(), &CreateBundleOptions{Hostname: "vm-964", EKAlgorithm: EKAlgorithmRSA})

	require.NoError(t, err)
	require.Equal(t, "CN=vm-964", info.Subject)
	require.Contains(t, info.Fingerprint, "sha256:")

	stored, err := NewEKCertInjector(socketPath, nil).ReadCertificate(ctx, EKAlgorithmRSA)
	require.NoError(t, err)
	require.Equal(t, "vm-964", stored.Subject.CommonName)
}

func TestCoverage964_InjectEKCertificateCAUnavailable(t *testing.T) {
	cause := errors.New("ca offline")
	service, err := NewService(createTestConfig(t), logging.DefaultLogger(), &mockCA{returnErr: cause})
	require.NoError(t, err)

	_, err = service.injectEKCertificate(context.Background(), serveSimulatorOnSocket(t), t.TempDir(), &CreateBundleOptions{Hostname: "vm-964", EKAlgorithm: EKAlgorithmRSA})

	var caUnavailable ErrCAUnavailable
	require.True(t, errors.As(err, &caUnavailable), "got %v", err)
	require.ErrorIs(t, err, cause)
}

func TestCoverage964_InjectEKCertificateForCloneWithoutCA(t *testing.T) {
	service, err := NewService(createTestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)

	info, err := service.injectEKCertificateForClone(context.Background(), t.TempDir(), "vm-964", EKAlgorithmRSA)

	require.NoError(t, err)
	require.Nil(t, info, "without a CA no EK certificate is issued")
}
