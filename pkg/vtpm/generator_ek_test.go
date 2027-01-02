package vtpm

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/swtpm"
	"github.com/stretchr/testify/require"
)

func TestCoverage964_ReadEKCertFromRunningTPM(t *testing.T) {
	ctx := tenantCtx()
	service, err := NewService(createTestConfig(t), logging.DefaultLogger(), &mockCA{})
	require.NoError(t, err)
	socketPath := serveSimulatorOnSocket(t)
	service.mu.Lock()
	service.instances["ek-964"] = &runningInstance{swtpm: &swtpm.SWTPM{}, socketPath: socketPath}
	service.mu.Unlock()
	generator := &GeneratorService{vtpmService: service, logger: logging.DefaultLogger()}
	bundle := &Bundle{
		ID: "ek-964", Manifest: &Manifest{EKAlgorithm: EKAlgorithmRSA},
		Runtime: BundleRuntime{Running: true, SocketPath: socketPath},
	}

	_, err = generator.readEKCertFromRunningTPM(ctx, bundle)
	var genErr ErrEKGenerationFailed
	require.ErrorAs(t, err, &genErr, "no EK certificate has been injected yet")

	_, err = service.injectEKCertificate(ctx, socketPath, t.TempDir(), &CreateBundleOptions{Hostname: "vm-964", EKAlgorithm: EKAlgorithmRSA})
	require.NoError(t, err)

	cert, err := generator.readEKCertFromRunningTPM(ctx, bundle)
	require.NoError(t, err)
	require.Equal(t, "vm-964", cert.Subject.CommonName)
}

func TestCoverage964_ExtractEKSerial(t *testing.T) {
	cfg := createTestConfig(t)
	service, err := NewService(cfg, logging.DefaultLogger(), nil)
	require.NoError(t, err)
	writeBundleManifestJSON(t, cfg, "serial-964", `{"version":"1.0","tenant_id":"tenant-a","id":"serial-964","ek_certificate":{"serial_number":"0a1b"}}`)
	writeBundleManifest(t, cfg, "plain-964")
	generator := &GeneratorService{vtpmService: service, logger: logging.DefaultLogger()}

	tests := []struct {
		id     string
		serial string
	}{
		{"serial-964", "0a1b"},
		{"plain-964", ""},
		{"missing-964", ""},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			require.Equal(t, tt.serial, generator.extractEKSerial(tenantCtx(), &VTPMInstance{ID: tt.id}))
		})
	}
}

func TestCoverage964_GeneratorEKCertificateFile(t *testing.T) {
	ctx := tenantCtx()
	cfg := createTestConfig(t)
	service, err := NewService(cfg, logging.DefaultLogger(), &mockCA{})
	require.NoError(t, err)
	generator := &GeneratorService{vtpmService: service, logger: logging.DefaultLogger()}
	writeBundleManifest(t, cfg, "file-964")
	ekCertPath := filepath.Join(cfg.BundlePath("file-964"), "tpm", "ek.crt")

	require.NoError(t, os.WriteFile(ekCertPath, []byte("not DER"), 0600))
	_, err = generator.ExportEKCertificate(ctx, "file-964")
	var genErr ErrEKGenerationFailed
	require.ErrorAs(t, err, &genErr)

	// Without a fingerprint in the manifest it is computed from ek.crt.
	cert := newTestEKCertificate(t, 0)
	require.NoError(t, os.WriteFile(ekCertPath, cert.Raw, 0600))
	fingerprint, err := generator.GetEKFingerprint(ctx, "file-964")
	require.NoError(t, err)
	require.Equal(t, certFingerprint(cert), fingerprint)
}
