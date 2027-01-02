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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tpmowner"
)

// nbdBootPCRs are the registers that tell the live environment from the
// installed image: Secure Boot state and the measured UKI.
var nbdBootPCRs = []uint{7, 9, 11}

// openNBDTPM opens sim as one start of the node does, with the handles of the
// platform templates. The IAK and IDevID take no platform policy, so no boot
// register authorizes them. The error is xkmssdk.ErrTPMNotInitialized while
// the TPM holds no EK.
func openNBDTPM(sim *simulator.Simulator) (xkmssdk.TrustedPlatformModule, error) {
	rsa2048 := func() *xkmssdk.RSAConfig { return &xkmssdk.RSAConfig{KeySize: 2048} }
	return xkmssdk.NewTPM2(&xkmssdk.TPMParams{
		Config: &xkmssdk.TPMConfig{
			Hash: "SHA-256",
			EK: &xkmssdk.EKConfig{
				CertHandle: 0x01C00002,
				Handle:     0x81010001,
				RSAConfig:  rsa2048(),
			},
			IdentityProvisioningStrategy: "IAK_IDEVID_SINGLE_PASS",
			IAK: &xkmssdk.IAKConfig{
				CN:                 "node-01",
				Hash:               crypto.SHA256.String(),
				Handle:             0x81010002,
				KeyAlgorithm:       x509.RSA.String(),
				RSAConfig:          rsa2048(),
				SignatureAlgorithm: x509.SHA256WithRSA.String(),
			},
			IDevID: &xkmssdk.IDevIDConfig{
				CN:                 "node-01",
				Hash:               crypto.SHA256.String(),
				Handle:             0x81020000,
				KeyAlgorithm:       x509.RSA.String(),
				Model:              "worker",
				RSAConfig:          rsa2048(),
				Serial:             "tp-node-01",
				SignatureAlgorithm: x509.SHA256WithRSA.String(),
			},
			PlatformPCR:     23,
			PlatformPCRBank: "sha256",
			GoldenPCRs:      []uint{7, 9},
			SSRK: &xkmssdk.SRKConfig{
				Handle:       0x81000001,
				KeyAlgorithm: x509.RSA.String(),
				RSAConfig:    rsa2048(),
			},
		},
		FQDN:      "node-01.example.com",
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Transport: transport.FromReadWriter(sim),
	})
}

// measureNBDBoot extends the boot registers with image and returns them.
func measureNBDBoot(t *testing.T, tpm xkmssdk.TrustedPlatformModule, image string) []xkmssdk.PCRBank {
	t.Helper()
	for _, pcr := range nbdBootPCRs {
		require.NoError(t, tpm.ExtendPCR(int(pcr), "sha256", []byte(image)))
	}
	banks, err := tpm.ReadPCRs(nbdBootPCRs)
	require.NoError(t, err)
	return banks
}

// placeEKCertificate puts the certificate a TPM maker ships at the EK
// certificate index.
func placeEKCertificate(t *testing.T, tpm xkmssdk.TrustedPlatformModule) {
	t.Helper()
	ek, err := tpm.EKRSA()
	require.NoError(t, err)
	maker, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "EK"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, &x509.Certificate{Subject: pkix.Name{CommonName: "TPM maker"}}, ek, maker)
	require.NoError(t, err)
	require.NoError(t, tpm.ProvisionEKCert(nil, der))
}

// nbdIdentityKeys are the public keys of the IAK and the IDevID.
type nbdIdentityKeys struct{ iak, idevid *rsa.PublicKey }

// requireIdentitySigns signs with the IAK and the IDevID that tpm holds and
// verifies both signatures under their public keys, which it returns.
func requireIdentitySigns(t *testing.T, tpm xkmssdk.TrustedPlatformModule) nbdIdentityKeys {
	t.Helper()
	sign := func(attrs *xkmssdk.KeyAttributes, err error) *rsa.PublicKey {
		require.NoError(t, err)
		message := []byte("the node proves its identity")
		digest, ticket, err := tpm.Hash(attrs, message)
		require.NoError(t, err)
		signature, err := tpm.SignValidate(attrs, digest, ticket)
		require.NoError(t, err)
		key, err := x509.ParsePKIXPublicKey(attrs.TPMAttributes.PublicKeyBytes)
		require.NoError(t, err)
		pub, ok := key.(*rsa.PublicKey)
		require.True(t, ok, "the key is a %T", key)
		sum := sha256.Sum256(message)
		require.NoError(t, rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], signature))
		return pub
	}
	return nbdIdentityKeys{iak: sign(tpm.IAKAttributes()), idevid: sign(tpm.IDevIDAttributes())}
}

// The IAK and the IDevID that the live environment makes sign after the
// installed image has started: they are the same keys, although the boot
// registers differ, and they still sign once the TPM is owned with the SO PIN.
func TestDisklessNBDIdentity_SignsUnderTheInstalledImage(t *testing.T) {
	sim := newTPMSimulator(t)

	live, err := openNBDTPM(sim)
	require.ErrorIs(t, err, xkmssdk.ErrTPMNotInitialized)
	liveRegisters := measureNBDBoot(t, live, "live environment")
	require.NoError(t, live.Install(nil, &xkmssdk.InstallOptions{EK: true, SSRK: true}))
	placeEKCertificate(t, live)
	require.NoError(t, live.Install(nil, &xkmssdk.InstallOptions{EK: true, SSRK: true, IAK: true, IDevID: true}))
	made := requireIdentitySigns(t, live)

	// The node restarts from its export.
	require.NoError(t, sim.Reset())
	installed, err := openNBDTPM(sim)
	require.NoError(t, err)
	require.NotEqual(t, liveRegisters, measureNBDBoot(t, installed, "installed image"))
	require.Equal(t, made, requireIdentitySigns(t, installed))

	soPIN, err := xkmssdk.NewPasswordFromString("123456")
	require.NoError(t, err)
	require.NoError(t, tpmowner.TakeOwnership(installed, soPIN))
	require.Equal(t, made, requireIdentitySigns(t, installed))
}
