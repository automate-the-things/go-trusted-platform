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

package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/issuance/issuancetest"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
)

// sdkJSSignCSRBody is the body the JavaScript SDK's signCSR sends
// (sdk/javascript/src/services/ca-service.ts): the request object itself,
// with the protojson lowerCamel names csrPem and validDays.
func sdkJSSignCSRBody(t *testing.T, csrPem string, validDays int) []byte {
	t.Helper()
	body, err := json.Marshal(struct {
		CsrPem    string `json:"csrPem"`
		ValidDays int    `json:"validDays"`
	}{CsrPem: csrPem, ValidDays: validDays})
	require.NoError(t, err)
	return body
}

// postSDKJSSignCSR sends body through the CA router to the real SignCSR
// handler, as a caller whose platform token carries scopes.
func postSDKJSSignCSR(t *testing.T, body []byte, scopes ...string) (*httptest.ResponseRecorder, *mockHttpWriter, *issuancetest.CA) {
	t.Helper()
	key := deviceKey(t)
	signer := issuancetest.NewCA(t)
	writer := &mockHttpWriter{}
	caRouter := NewCARouter(newTestLogger(), &mockCertificateAuthority{
		initialized: true,
		signCSRFn:   signer.SignCSR,
	}, writer).WithKMS(issuancetest.NewKMS(t, "rpi/fleet", &key.PublicKey))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/sign-csr", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(iammw.SetAuthorizedContext(req.Context(),
		&platformtoken.AuthorizedContext{Subject: "admin", TenantID: "tenant-a", Scopes: scopes}))
	rec := httptest.NewRecorder()
	newTestRouter(caRouter).ServeHTTP(rec, req)
	return rec, writer, signer
}

// TestSDKJSSignCSRBody feeds the router the exact body the JavaScript SDK's
// signCSR builds. The decoder is protojson: csrPem and validDays must reach
// the CA, which certifies the CSR's key for code signing and answers 201
// with the certificate reply issueCertificate also answers.
func TestSDKJSSignCSRBody(t *testing.T) {
	key := deviceKey(t)
	csr := string(issuancetest.CSR(t, key, "rpi/fleet"))

	rec, writer, signer := postSDKJSSignCSR(t, sdkJSSignCSRBody(t, csr, 30), SignCSRScope)

	require.Equal(t, http.StatusCreated, writer.lastStatus, rec.Body.String())
	require.NotNil(t, signer.Opts, "the CA was not asked to sign")
	assert.Equal(t, 30, signer.Opts.ValidityDays)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, signer.Opts.ExtKeyUsage)

	payload := decodeProtoBody(t, rec)
	certJSON, ok := payload["certificate"].(map[string]interface{})
	require.True(t, ok, "payload.certificate should be an object")
	pemField, ok := certJSON["pem"].(string)
	require.True(t, ok, "payload.certificate.pem should be a string")
	pemBytes, err := base64.StdEncoding.DecodeString(pemField)
	require.NoError(t, err)
	block, _ := pem.Decode(pemBytes)
	require.NotNil(t, block, "no certificate PEM in the response")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.True(t, key.PublicKey.Equal(cert.PublicKey), "the certificate does not certify the CSR's key")
}

// TestSDKJSSignCSRBody_NeedsTheScope pins the 403 the SDK passes on: the same
// body from a caller whose token lacks ca:sign-csr never reaches the CA.
func TestSDKJSSignCSRBody_NeedsTheScope(t *testing.T) {
	csr := string(issuancetest.CSR(t, deviceKey(t), "rpi/fleet"))

	rec, writer, signer := postSDKJSSignCSR(t, sdkJSSignCSRBody(t, csr, 30), "ca:write")

	assert.Equal(t, http.StatusForbidden, writer.lastStatus, rec.Body.String())
	assert.Nil(t, signer.Opts, "the CA was asked to sign without ca:sign-csr")
}
