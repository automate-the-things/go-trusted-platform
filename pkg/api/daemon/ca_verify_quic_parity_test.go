//go:build codec_msgpack

package daemon

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkgrpc "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
)

// revokingParityCA is the parity CA with one serial its in-memory lookup
// reports revoked.
type revokingParityCA struct {
	*recordingCA
	revoked *big.Int
}

func (c *revokingParityCA) IsRevoked(serial *big.Int) (bool, error) {
	return c.revoked != nil && serial.Cmp(c.revoked) == 0, nil
}

// TestCAVerifyCertificate_QUICMatchesGRPC drives VerifyCertificate through
// the Go SDK's gRPC and QUIC clients against the same CA (docs/SPEC.md line
// 52 parity): the SDK's VerifyRevocation and TrustedRoots must reach the
// QUIC handler, and both transports must return the shared verdict.
func TestCAVerifyCertificate_QUICMatchesGRPC(t *testing.T) {
	f := newCAParityFixture(t)
	root := f.ca.trustedRoot
	leaf := f.ca.issuedCert

	// A root the platform CA does not hold, anchoring its own leaf.
	extRoot, extKey := parityCertificate(t, &x509.Certificate{
		SerialNumber:          big.NewInt(77),
		Subject:               pkix.Name{CommonName: "External Root"},
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, nil)
	extLeaf, _ := parityCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(78),
		Subject:      pkix.Name{CommonName: "external.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, extRoot, extKey)
	extRootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: extRoot.Raw})

	ca := &revokingParityCA{recordingCA: f.ca, revoked: leaf.SerialNumber}
	_ = root

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	serveGRPC(t, NewCAGRPCService(logging.DefaultLogger(), ca, nil), lis, grpc.Creds(credentials.NewTLS(f.tls.ServerTLSConfig())))
	grpcAdapter, err := sdkgrpc.Connect(context.Background(), platform.NewOptions(
		platform.WithGRPCAddr(lis.Addr().String()),
		platform.WithTLSConfig(f.tls.ClientTLSConfig()),
	))
	grpcClient := connect(t, grpcAdapter, err)

	auth := quic.NewAuthMiddleware(
		quic.WithQUICTokenValidator(scopedTokenValidator{scopes: []string{"ca:*", "certs:*"}}),
		quic.WithQUICRequireAuth(true),
	)
	handler, err := NewQUICServiceHandler(logging.DefaultLogger(), WithQUICAuthMiddleware(auth))
	require.NoError(t, err)
	handler.SetCAHandler(quic.NewCAHandler(logging.DefaultLogger(), ca, nil))
	quicClient := serveQUICCA(t, f.tls, handler)

	cases := map[string]*platformv1.VerifyCertificateRequest{
		"revoked platform leaf":   {CertificateDer: leaf.Raw, VerifyRevocation: true},
		"unchecked platform leaf": {CertificateDer: leaf.Raw},
		"caller-supplied root":    {CertificateDer: extLeaf.Raw, TrustedRoots: [][]byte{extRootPEM}},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			want, err := grpcClient.VerifyCertificate(ctx, req)
			require.NoError(t, err)
			got, err := quicClient.VerifyCertificate(ctx, req)
			require.NoError(t, err)
			assert.Equal(t, want.GetValid(), got.GetValid(), "Valid (gRPC errors %v, QUIC errors %v)", want.GetErrors(), got.GetErrors())
			assert.Equal(t, want.GetRevoked(), got.GetRevoked(), "Revoked")
			assert.Equal(t, want.GetErrors(), got.GetErrors(), "Errors")
			assert.Equal(t, want.GetChain(), got.GetChain(), "Chain")
			require.NotNil(t, got.GetStatus(), "QUIC must return the verification status")
			assert.Equal(t, want.GetStatus().GetSuccess(), got.GetStatus().GetSuccess(), "Status.Success")
			assert.Equal(t, want.GetStatus().GetMessage(), got.GetStatus().GetMessage(), "Status.Message")
		})
	}
	// The gRPC verdicts the QUIC transport must match.
	resp, err := grpcClient.VerifyCertificate(context.Background(), cases["revoked platform leaf"])
	require.NoError(t, err)
	require.True(t, resp.GetRevoked(), "gRPC must report the platform leaf revoked: %v", resp.GetErrors())
	resp, err = grpcClient.VerifyCertificate(context.Background(), cases["caller-supplied root"])
	require.NoError(t, err)
	require.True(t, resp.GetValid(), "gRPC must anchor the external leaf at its supplied root: %v", resp.GetErrors())
}
