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

package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/vm"
)

// TestVMVerifier_PlatformCAEKProfile checks the VM verifier's EK profile
// against the certificates the real platform CA issues: its EK certificates
// pass, and a TLS certificate from the same CA does not.
func TestVMVerifier_PlatformCAEKProfile(t *testing.T) {
	ctx := context.Background()
	a := newCAHarness(t)

	rsaEK := provisionHarnessEKCert(t, a)
	eccKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	eccEK, err := a.CA.IssueEKCertificate(ctx, &quicbaasca.CACertificateRequest{
		Subject: quicbaasca.CASubject{CommonName: "guest.example.internal"},
	}, &eccKey.PublicKey)
	require.NoError(t, err)
	tlsCert, err := a.CA.IssueCertificate(ctx, &quicbaasca.CACertificateRequest{
		Subject:     quicbaasca.CASubject{CommonName: "tls.example.internal", Organization: "Coverage"},
		Valid:       1,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	})
	require.NoError(t, err)

	bundle, err := a.CA.CABundle()
	require.NoError(t, err)
	var roots []*x509.Certificate
	for block, rest := pem.Decode(bundle); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		roots = append(roots, cert)
	}
	require.NotEmpty(t, roots)
	verifier := vm.NewVMVerifier()
	require.NoError(t, verifier.Initialize(ctx, &vm.VerifierConfig{PlatformCACert: roots[0], TrustedRoots: roots[1:]}))

	require.NoError(t, verifier.VerifyEKCertificate(ctx, &vm.VMIdentity{VMID: "guest", EKCertificate: rsaEK}))
	require.NoError(t, verifier.VerifyEKCertificate(ctx, &vm.VMIdentity{VMID: "guest", EKCertificate: eccEK}))

	var refused vm.ErrEKCertificateInvalid
	err = verifier.VerifyEKCertificate(ctx, &vm.VMIdentity{VMID: "guest", EKCertificate: tlsCert.Certificate})
	require.ErrorAs(t, err, &refused, "the TLS certificate chains to the CA and is refused by its profile")
}
