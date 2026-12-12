//go:build integration

package ca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"

	quicbaaspb "github.com/jeremyhahn/go-quicbaas/api/proto"
	"google.golang.org/grpc"

	"github.com/jeremyhahn/go-trusted-platform/pkg/secureboot"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// UnixKMSKeyCSR creates an ECDSA P-256 signing key keyID in the platform
// KMS and returns the CSR for it (Subject CN = keyID), made over platformd's
// Unix socket. It takes the steps `platformctl kms key csr` takes
// (pkg/cli/commands/kms/key_csr.go createKeyCSR): the key and its public
// key come from the quicbaas KMS service the socket serves, and the request
// is signed by the platform KMS Sign RPC, so the private key never leaves
// the KMS.
//
// The CA suite makes its KMS key's CSR here rather than through
// platformctl because platformctl's quicbaas KMS client dials platformd's
// gRPC TCP listener, which the harness turns off while the mTLS gRPC leg is
// dropped (#3000). The socket runs on every leg, so the CSR success
// subtests run on every transport that still runs.
func UnixKMSKeyCSR(ctx context.Context, keyID string) (csrPEM []byte, err error) {
	socketPath := resolveCLISocketPath()
	conn, err := grpc.NewClient("unix://"+socketPath, helpers.GRPCUnixCredentials())
	if err != nil {
		return nil, ErrConnectionFailed{Protocol: "Unix KMS", Endpoint: socketPath, Err: err}
	}
	defer func() { err = errors.Join(err, conn.Close()) }()

	keys := quicbaaspb.NewKeyManagementClient(conn)
	if _, err := keys.GenerateKey(ctx, &quicbaaspb.GenerateKeyRequest{
		Name: keyID,
		KeySpec: &quicbaaspb.KeySpec{
			Algorithm: quicbaaspb.KeyAlgorithm_KEY_ALG_ECDSA_P256,
			Usage:     []quicbaaspb.KeyUsage{quicbaaspb.KeyUsage_KEY_USAGE_SIGN, quicbaaspb.KeyUsage_KEY_USAGE_VERIFY},
		},
	}); err != nil {
		return nil, ErrCallFailed{Protocol: "Unix KMS", Method: "GenerateKey", Err: err}
	}
	resp, err := keys.GetPublicKey(ctx, &quicbaaspb.GetPublicKeyRequest{KeyId: keyID})
	if err != nil {
		return nil, ErrCallFailed{Protocol: "Unix KMS", Method: "GetPublicKey", Err: err}
	}
	raw := resp.GetPublicKey()
	if block, _ := pem.Decode(raw); block != nil {
		raw = block.Bytes
	}
	public, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return nil, ErrCallFailed{Protocol: "Unix KMS", Method: "GetPublicKey", Err: err}
	}

	signer, err := secureboot.NewKMSKeySigner(platformv1.NewKeyManagementServiceClient(conn), keyID, public)
	if err != nil {
		return nil, ErrCallFailed{Protocol: "Unix KMS", Method: "Sign", Err: err}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: keyID}}, signer)
	if err != nil {
		return nil, ErrCallFailed{Protocol: "Unix KMS", Method: "Sign", Err: err}
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}
