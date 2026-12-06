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

package rest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	restsdk "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

// separateCALeaf returns a root CA and a leaf it issued, neither known to
// the mock platform CA.
func separateCALeaf(t *testing.T) (root, leaf *x509.Certificate) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Separate Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err = x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano() + 1),
		Subject:               pkix.Name{CommonName: "separate-leaf.example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)
	leaf, err = x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	return root, leaf
}

// decodeVerifyResponse reads a verify answer as the protobuf message the
// SDKs decode it into.
func decodeVerifyResponse(t *testing.T, body []byte) *platformv1.VerifyCertificateResponse {
	t.Helper()
	resp := &platformv1.VerifyCertificateResponse{}
	require.NoError(t, protojson.Unmarshal(body, resp), "body: %s", body)
	return resp
}

// TestCAHandlers_VerifyCertificate_GoSDKRoundTrip drives the daemon's REST
// verify through the Go SDK REST transport: the request (PEM or DER bytes
// encoded by the SDK) and the verdict (decoded as the protobuf response)
// both cross intact (docs/SPEC.md transport parity row).
func TestCAHandlers_VerifyCertificate_GoSDKRoundTrip(t *testing.T) {
	root, leaf := separateCALeaf(t)
	ca := newMockCAService()
	ca.rootCert = root
	_, router := setupCAHandlers(ca)
	srv := httptest.NewServer(router)
	defer srv.Close()

	adapter, err := restsdk.NewWithRoundTripper(srv.URL, http.DefaultTransport, "")
	require.NoError(t, err)
	client := platformv1.NewCAServiceClient(adapter.Connection())

	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	tests := []struct {
		name string
		req  *platformv1.VerifyCertificateRequest
	}{
		{"pem", &platformv1.VerifyCertificateRequest{CertificatePem: leafPEM, VerifyExpiration: true}},
		{"der", &platformv1.VerifyCertificateRequest{CertificateDer: leaf.Raw, VerifyExpiration: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := client.VerifyCertificate(context.Background(), tc.req)
			require.NoError(t, err)
			assert.True(t, resp.GetValid(), "errors: %v", resp.GetErrors())
			assert.True(t, resp.GetStatus().GetSuccess())
			assert.NotEmpty(t, resp.GetStatus().GetMessage())
			assert.NotNil(t, resp.GetTimestamp())
		})
	}
}
