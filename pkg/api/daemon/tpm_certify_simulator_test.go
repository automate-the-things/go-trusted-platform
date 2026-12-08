package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestTPMSimulator_CertifySSRK runs Certify against a provisioned simulator
// TPM, as the real-server Playwright harness does (#2068): the IAK certifies
// the SSRK at its persistent handle, and the service returns the signed
// TPMS_ATTEST with the caller's nonce echoed. The web spec on /tpm/credential
// relies on this succeeding, so it no longer accepts a refusal.
func TestTPMSimulator_CertifySSRK(t *testing.T) {
	tpm := newSimulatedTPM(t)
	svc := newTPMGRPCServiceWith(tpm)
	nonce := []byte("e2e-certify")

	resp, err := svc.Certify(context.Background(), &platformv1.CertifyRequest{
		KeyHandle: 0x81000001,
		Nonce:     nonce,
	})
	require.NoError(t, err, "the IAK certifies the SSRK on a provisioned TPM")
	assert.NotEmpty(t, resp.GetCertifyInfo(), "certify_info carries the TPMS_ATTEST")
	assert.NotEmpty(t, resp.GetSignature(), "the attestation is signed")
	assert.NotEmpty(t, resp.GetAttestingKeyPublic(), "the attesting (IAK) public key is returned")
	assert.NotEmpty(t, resp.GetAttestedKeyPublic(), "the certified (SSRK) public key is returned")
	assert.Equal(t, nonce, resp.GetNonce(), "the nonce is echoed")
	assert.Contains(t, string(resp.GetCertifyInfo()), string(nonce), "the TPMS_ATTEST carries the nonce")
}
