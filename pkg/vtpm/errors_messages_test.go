package vtpm

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCoverage964_ErrorMessages(t *testing.T) {
	cause := errors.New("cause")
	tests := []struct {
		name    string
		err     error
		message string
		unwraps bool
	}{
		{"nil resolved target", ErrNilResolvedTarget{}, "vtpm: resolved TPM target is nil", false},
		{"unknown target", ErrUnknownTPMTarget{Target: 9}, "vtpm: unknown TPM target 9", false},
		{"device open failed", ErrTPMDeviceOpenFailed{Device: "/dev/tpm0", Cause: cause}, "vtpm: failed to open TPM device /dev/tpm0: cause", true},
		{"nil tpm config", ErrNilTPMConfig{}, "vtpm: tpm configuration is nil", false},
		{"hardware unavailable", ErrHardwareTPMUnavailable{Device: "/dev/tpm0", Cause: cause}, "vtpm: hardware TPM device /dev/tpm0 unavailable: cause", true},
		{"socket unavailable", ErrSwtpmSocketUnavailable{Socket: "/run/s.sock", Cause: cause}, "vtpm: swtpm socket /run/s.sock unavailable: cause", true},
		{"no tpm detected", ErrNoTPMDetected{Cause: cause}, "vtpm: no TPM detected (device: auto): cause", true},
		{"not char device", ErrNotCharDevice{Path: "/tmp/x"}, "vtpm: /tmp/x exists but is not a TPM character device", false},
		{"not unix socket", ErrNotUnixSocket{Path: "/tmp/x"}, "vtpm: /tmp/x exists but is not a unix domain socket", false},
		{"attestor needs tpm", ErrVMAttestorDeviceTPMRequired{}, "vtpm: VM attestor device requires a TPM", false},
		{"unsupported quote algorithm", ErrUnsupportedQuoteAlgorithm{Algorithm: "sha1"}, `vtpm: unsupported quote hash algorithm "sha1": only sha256 is supported`, false},
		{"vm quote failed", ErrVMQuoteFailed{Cause: cause}, "vtpm: VM quote failed: cause", true},
		{"vm pcr read failed", ErrPCRReadFailedVM{PCR: 7, Cause: cause}, "vtpm: failed to read PCR 7: cause", true},
		{"pcr bank value missing", ErrPCRBankValueNotFound{PCR: 7, Algorithm: "sha256"}, "vtpm: PCR 7 not found in sha256 bank", false},
		{"aik public key", ErrAIKPublicKeyUnavailable{Cause: cause}, "vtpm: AIK public key unavailable: cause", true},
		{"aik signature algorithm", ErrAIKSignatureAlgorithmUnavailable{Cause: cause}, "vtpm: AIK signature algorithm unavailable: cause", true},
		{"ek certificate", ErrEKCertificateUnavailable{Cause: cause}, "vtpm: EK certificate unavailable: cause", true},
		{"no ek certificate", ErrVMAttestorDeviceNoEKCert{}, "vtpm: vTPM has no EK certificate", false},
		{"generation failed with cause", ErrGenerationFailed{Reason: "ek", Cause: cause}, "vtpm: generation failed: ek: cause", true},
		{"generation failed without cause", ErrGenerationFailed{Reason: "ek"}, "vtpm: generation failed: ek", false},
		{"missing hostname", ErrMissingHostname{}, "vtpm: hostname is required", false},
		{"nv buffer max", ErrNVBufferMaxUnavailable{Cause: cause}, "vtpm: TPM_PT_NV_BUFFER_MAX unavailable: cause", true},
		{"attestation key missing", ErrVTPMAttestationKeyMissing{SocketPath: "/run/s.sock", Cause: cause}, "vtpm: the provisioned vTPM at /run/s.sock has no attestation key: cause", true},
		{"wrapped error", &WrappedError{Msg: "context", Err: cause}, "context: cause", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.message, tt.err.Error())
			require.Equal(t, tt.unwraps, errors.Is(tt.err, cause))
		})
	}
}
