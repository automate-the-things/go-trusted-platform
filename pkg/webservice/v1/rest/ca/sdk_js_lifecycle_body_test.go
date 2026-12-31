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
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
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

// TestSDKJSVerifyCertificateBody sends the router the body the JavaScript
// SDK's verifyCertificate builds from a PEM certificate: certificate_pem is a
// bytes field, so the PEM text travels as base64. The PEM text itself, which
// the SDK used to send, is refused by the decoder.
func TestSDKJSVerifyCertificateBody(t *testing.T) {
	key := deviceKey(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "verify.example.com"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	post := func(certificatePem string) (*fakeCAService, int) {
		body, err := json.Marshal(map[string]any{"certificatePem": certificatePem, "verifyRevocation": true})
		require.NoError(t, err)
		service := &fakeCAService{}
		writer := &mockHttpWriter{}
		caRouter := NewCARouter(newTestLogger(), &mockCertificateAuthority{initialized: true}, writer).WithService(service)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/certificates/verify", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		newTestRouter(caRouter).ServeHTTP(httptest.NewRecorder(), req)
		return service, writer.lastStatus
	}

	service, code := post(base64.StdEncoding.EncodeToString(certPEM))
	require.Equal(t, http.StatusOK, code)
	require.NotNil(t, service.verifyReq)
	assert.Equal(t, certPEM, service.verifyReq.GetCertificatePem())
	assert.True(t, service.verifyReq.GetVerifyRevocation())

	service, code = post(string(certPEM))
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Nil(t, service.verifyReq, "PEM text is not base64")
}

// TestSDKJSSignCSRBody_NeedsTheScope pins the 403 the SDK passes on: the same
// body from a caller whose token lacks ca:sign-csr never reaches the CA.
func TestSDKJSSignCSRBody_NeedsTheScope(t *testing.T) {
	csr := string(issuancetest.CSR(t, deviceKey(t), "rpi/fleet"))

	rec, writer, signer := postSDKJSSignCSR(t, sdkJSSignCSRBody(t, csr, 30), "ca:write")

	assert.Equal(t, http.StatusForbidden, writer.lastStatus, rec.Body.String())
	assert.Nil(t, signer.Opts, "the CA was asked to sign without ca:sign-csr")
}

// The paths and bodies the JavaScript SDK's initCA, installCACertificates and
// uninstallCACertificates send (sdk/javascript/src/services/ca-service.ts).
// includeIntermediates is left out of the body when the caller does not set it.
const (
	sdkJSInitCAPath      = "/api/v1/ca/init"
	sdkJSInstallCAPath   = "/api/v1/ca/trust/install"
	sdkJSUninstallCAPath = "/api/v1/ca/trust/uninstall"

	sdkJSEmptyBody = `{}`
)

// sdkJSCATrustBodies are the bodies of the two trust store calls, with the
// value of include_intermediates each must give the service.
var sdkJSCATrustBodies = []struct {
	name          string
	body          string
	intermediates bool
}{
	{"set", `{"includeIntermediates":true}`, true},
	{"set to false", `{"includeIntermediates":false}`, false},
	{"left out", sdkJSEmptyBody, false},
}

// postSDKJSLifecycle sends body through the CA router to service, as a caller
// who holds the granted scopes.
func postSDKJSLifecycle(service *fakeLifecycleService, path, body string, granted fakeScopes) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	lifecycleRouter(granted, service).ServeHTTP(rec, req)
	return rec
}

// TestSDKJSInitCABody sends the router the empty object the JavaScript SDK's
// initCA sends: it reaches the CA service without force, and the answer has
// the field names of the SDK's InitCAResponse.
func TestSDKJSInitCABody(t *testing.T) {
	service := &fakeLifecycleService{}

	rec := postSDKJSLifecycle(service, sdkJSInitCAPath, sdkJSEmptyBody, fakeScopes{InitScope: true})

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotNil(t, service.initReq, "the request did not reach the service")
	assert.False(t, service.initReq.GetForce())
	payload := decodeProtoBody(t, rec)
	assert.Equal(t, "CA initialised", requireObject(t, payload, "status")["message"])
	assert.Equal(t, true, requireObject(t, payload, "caInfo")["isInitialized"])
}

// TestSDKJSInstallCACertificatesBody sends the router the bodies the
// JavaScript SDK's installCACertificates builds.
func TestSDKJSInstallCACertificatesBody(t *testing.T) {
	for _, tc := range sdkJSCATrustBodies {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeLifecycleService{}

			rec := postSDKJSLifecycle(service, sdkJSInstallCAPath, tc.body, fakeScopes{TrustWriteScope: true})

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.NotNil(t, service.installReq, "the request did not reach the service")
			assert.Equal(t, tc.intermediates, service.installReq.GetIncludeIntermediates())
			payload := decodeProtoBody(t, rec)
			assert.Equal(t, true, requireObject(t, payload, "status")["success"])
			assert.EqualValues(t, 1, payload["certificatesInstalled"])
			assert.Equal(t, "/tmp/ca.crt", payload["installPath"])
		})
	}
}

// TestSDKJSUninstallCACertificatesBody sends the router the bodies the
// JavaScript SDK's uninstallCACertificates builds. The fake removes nothing,
// and the answer still carries certificatesRemoved, as 0.
func TestSDKJSUninstallCACertificatesBody(t *testing.T) {
	for _, tc := range sdkJSCATrustBodies {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeLifecycleService{}

			rec := postSDKJSLifecycle(service, sdkJSUninstallCAPath, tc.body, fakeScopes{TrustWriteScope: true})

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.NotNil(t, service.uninstallReq, "the request did not reach the service")
			assert.Equal(t, tc.intermediates, service.uninstallReq.GetIncludeIntermediates())
			payload := decodeProtoBody(t, rec)
			assert.Equal(t, true, requireObject(t, payload, "status")["success"])
			assert.EqualValues(t, 0, payload["certificatesRemoved"])
		})
	}
}

// TestSDKJSLifecycleBodies_NeedTheirScope pins the 403 the SDK passes on: a
// caller who holds only the scope of the other route does not reach the
// CA service with any of the three bodies.
func TestSDKJSLifecycleBodies_NeedTheirScope(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		body  string
		other string
	}{
		{"initCA", sdkJSInitCAPath, sdkJSEmptyBody, TrustWriteScope},
		{"installCACertificates", sdkJSInstallCAPath, sdkJSCATrustBodies[0].body, InitScope},
		{"uninstallCACertificates", sdkJSUninstallCAPath, sdkJSCATrustBodies[0].body, InitScope},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeLifecycleService{}

			rec := postSDKJSLifecycle(service, tc.path, tc.body, fakeScopes{tc.other: true})

			assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.False(t, service.reached(), "the request reached the service without its scope")
		})
	}
}

// requireObject returns the JSON object payload holds under field.
func requireObject(t *testing.T, payload map[string]interface{}, field string) map[string]interface{} {
	t.Helper()
	object, ok := payload[field].(map[string]interface{})
	require.True(t, ok, "payload.%s should be an object", field)
	return object
}
