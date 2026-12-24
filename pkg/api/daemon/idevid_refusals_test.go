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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// errOtherKeyCert carries the text the TPM library refuses a certificate for
// another key with.
var errOtherKeyCert = errors.New("tpm: certificate public key does not match TPM key")

// A held IAK is refused over REST as it is over gRPC and QUIC, before the TPM
// is asked to create another.
func TestRESTIAKGenerate_HeldIAKIsConflict(t *testing.T) {
	tpm := newIDevIDTestTPM()
	server := createTestRESTServer(t, nil)
	server.SetTPM2Service(tpm)

	rr := executeRESTRequest(t, server, http.MethodPost, "/api/v1/tpm/iak/generate",
		IAKGenerateRESTRequest{Algorithm: "ecdsa-p256"})

	assert.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
	assert.Contains(t, rr.Body.String(), "IAK already exists")
	assert.Zero(t, tpm.createIAKCalls, "a held IAK must not be created again")
}

// A certificate for another key is the caller's mistake on every transport.
func TestInstallCertificate_OtherKeyIsInvalid(t *testing.T) {
	tpm := newIDevIDTestTPM()
	tpm.writeIDevIDCertErr = errOtherKeyCert
	tpm.writeIAKCertErr = errOtherKeyCert
	certPEM := createIDevIDTestCertificatePEM(t)

	t.Run("gRPC", func(t *testing.T) {
		svc := createIDevIDTestService(t)
		svc.SetTPM2Service(tpm)

		_, err := svc.InstallIDevIDCertificate(context.Background(),
			&platformv1.InstallIDevIDCertificateRequest{CertificatePem: certPEM})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "IDevID: %v", err)

		_, err = svc.InstallIAKCertificate(context.Background(),
			&platformv1.InstallIAKCertificateRequest{CertificatePem: certPEM})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "IAK: %v", err)
	})

	t.Run("QUIC", func(t *testing.T) {
		handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICTPM2Service(tpm))
		for name, call := range map[string]struct {
			opcode byte
			body   interface{}
		}{
			"IDevID": {quicwire.OpIDevIDInstallCert, &IDevIDInstallCertRequest{CertificatePEM: string(certPEM)}},
			"IAK":    {quicwire.OpIAKInstallCert, &IAKInstallCertRequest{CertificatePEM: string(certPEM)}},
		} {
			payload, err := quicwire.EncodePayload(call.body)
			require.NoError(t, err)
			resp := handler.HandleRequest(context.Background(),
				&quicwire.Request{Opcode: call.opcode, Payload: payload})
			assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status, name)
		}
	})

	t.Run("REST", func(t *testing.T) {
		server := createTestRESTServer(t, nil)
		server.SetTPM2Service(tpm)

		rr := executeRESTRequest(t, server, http.MethodPost, "/api/v1/tpm/idevid/install",
			IDevIDInstallCertRESTRequest{CertificatePEM: string(certPEM)})
		assert.Equal(t, http.StatusBadRequest, rr.Code, "IDevID: %s", rr.Body.String())

		rr = executeRESTRequest(t, server, http.MethodPost, "/api/v1/tpm/iak/install",
			IAKInstallCertRESTRequest{CertificatePEM: string(certPEM)})
		assert.Equal(t, http.StatusBadRequest, rr.Code, "IAK: %s", rr.Body.String())
	})
}
