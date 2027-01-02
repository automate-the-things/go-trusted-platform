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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"testing"
	"time"

	tpmgo "github.com/google/go-tpm/tpm2"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// installREST sends request to the REST install route and returns the status.
func (f *chainFixture) installREST(t *testing.T, request []byte) int {
	t.Helper()
	server := createTestRESTServer(t, nil)
	server.SetTPM2Service(f.tpm)
	server.SetIDevIDService(f.svc)
	return executeRESTRequest(t, server, http.MethodPost, "/api/v1/tpm/idevid/install",
		IDevIDInstallCertRESTRequest{CertificatePEM: string(request)}).Code
}

// installQUIC sends request to the QUIC install operation of a handler that
// uses svc and returns the status.
func (f *chainFixture) installQUIC(t *testing.T, svc *IDevIDGRPCService, request []byte) byte {
	t.Helper()
	h := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICTPM2Service(f.tpm))
	if svc != nil {
		h.SetIDevIDService(svc)
	}
	payload, err := quicwire.EncodePayload(&IDevIDInstallCertRequest{CertificatePEM: string(request)})
	require.NoError(t, err)
	return h.HandleRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpIDevIDInstallCert, Payload: payload}).Status
}

func TestInstallIDevIDCertificate_EveryTransportKeepsTheIssuers(t *testing.T) {
	type outcome struct{ installed, badRequest, noDirectory, tpmRefused any }
	for name, transport := range map[string]struct {
		install func(*testing.T, *chainFixture, []byte) any
		want    outcome
	}{
		"REST": {
			install: func(t *testing.T, f *chainFixture, request []byte) any { return f.installREST(t, request) },
			want: outcome{
				installed: http.StatusOK, badRequest: http.StatusBadRequest,
				noDirectory: http.StatusConflict, tpmRefused: http.StatusInternalServerError,
			},
		},
		"QUIC": {
			install: func(t *testing.T, f *chainFixture, request []byte) any { return f.installQUIC(t, f.svc, request) },
			want: outcome{
				installed: quicwire.StatusOK, badRequest: quicwire.StatusInvalidArgument,
				noDirectory: quicwire.StatusFailedPrecondition, tpmRefused: quicwire.StatusInternalError,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newChainFixture(t)
			f.trustRoots(t, f.root)
			require.Equal(t, transport.want.installed, transport.install(t, f, pemCertificates(f.device, f.root, f.intermediate)))
			verdict := f.chain(t, f.device, f.intermediate, f.root)
			assert.Equal(t, platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_VALID, verdict.GetStatus(), verdict.GetReason())

			t.Run("a foreign certificate is refused", func(t *testing.T) {
				f := newChainFixture(t)
				_, foreign, _ := issueDeviceChain(t)
				assert.Equal(t, transport.want.badRequest, transport.install(t, f, pemCertificates(f.device, foreign)))
				assert.Nil(t, f.tpm.installed)
			})
			t.Run("issuers that cannot be kept are not dropped", func(t *testing.T) {
				f := newChainFixture(t)
				f.svc.SetPlatformDir("")
				assert.Equal(t, transport.want.noDirectory, transport.install(t, f, pemCertificates(f.device, f.intermediate)))
				assert.Nil(t, f.tpm.installed)
			})
			t.Run("nothing is kept when the TPM refuses", func(t *testing.T) {
				f := newChainFixture(t)
				f.tpm.writeIDevIDCertErr = errors.New("install failed")
				assert.Equal(t, transport.want.tpmRefused, transport.install(t, f, pemCertificates(f.device, f.intermediate)))
				assert.Empty(t, f.files(t))
			})
		})
	}
	t.Run("QUIC without the IDevID service", func(t *testing.T) {
		f := newChainFixture(t)
		assert.Equal(t, quicwire.StatusFailedPrecondition, f.installQUIC(t, nil, pemCertificates(f.device, f.intermediate)))
		assert.Nil(t, f.tpm.installed)
		assert.Equal(t, quicwire.StatusOK, f.installQUIC(t, nil, pemCertificates(f.device)))
	})
}

func TestGetIDevIDChain_OnlyAbsenceIsNotFound(t *testing.T) {
	// The TPM library's error for a TPM whose configuration names no IDevID.
	errNotSetUp := errors.New("tpm: IDevID not configured")
	for name, tt := range map[string]struct {
		err  error
		want codes.Code
	}{
		"the library's absence":         {errNoIDevIDCertificate, codes.NotFound},
		"the library's absence wrapped": {fmt.Errorf("read: %w", errNoIDevIDCertificate), codes.NotFound},
		"an empty store":                {fmt.Errorf("read: %w", xkmssdk.ErrTPMStoreCertNotFound), codes.NotFound},
		"an empty NV index":             {fmt.Errorf("read: %w", tpmgo.TPMRCHandle), codes.NotFound},
		"no IDevID set up":              {errNotSetUp, codes.NotFound},
		"no IDevID set up wrapped":      {fmt.Errorf("read: %w", errNotSetUp), codes.NotFound},
		"no certificate store":          {errors.New("tpm: certificate store not configured"), codes.Internal},
		"its text inside another error": {errors.New("read: " + errNotSetUp.Error()), codes.Internal},
		"a store that cannot be read":   {errors.New("input/output error"), codes.Internal},
		"another thing not found":       {errors.New("storage backend not found"), codes.Internal},
	} {
		t.Run(name, func(t *testing.T) {
			f := newChainFixture(t)
			f.tpm.readIDevIDCertErr = tt.err
			_, err := f.svc.GetIDevIDChain(context.Background(), &platformv1.GetIDevIDChainRequest{})
			assert.Equal(t, tt.want, status.Code(err))
			if tt.want == codes.Internal {
				assert.ErrorContains(t, err, tt.err.Error())
			}
		})
	}
}

// anchorSource makes the platform's anchors come from a source that fails
// with err.
func (f *chainFixture) anchorSource(t *testing.T, err error) {
	t.Helper()
	anchor, anchorErr := trust.NewAnchor(trust.AnchorSourceFunc(func(context.Context) ([]*x509.Certificate, error) {
		return nil, err
	}))
	require.NoError(t, anchorErr)
	f.svc.SetPlatformAnchor(anchor)
}

func TestGetIDevIDChain_AnchorSourceFails(t *testing.T) {
	f := newValidChainFixture(t)

	f.anchorSource(t, errors.New("certificate store offline"))
	_, err := f.svc.GetIDevIDChain(context.Background(), &platformv1.GetIDevIDChainRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err), "no verdict is given")
	assert.ErrorContains(t, err, "the platform anchors cannot be read")
	assert.ErrorContains(t, err, "certificate store offline")

	for name, absent := range map[string]error{
		"the node has no identity yet": app.ErrPlatformAnchorNoIdentity{},
		"the source holds no CA":       nil,
	} {
		t.Run(name, func(t *testing.T) {
			f.anchorSource(t, absent)
			verdict := f.chain(t, f.device, f.intermediate, f.root)
			assert.Equal(t, platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_INVALID, verdict.GetStatus())
			assert.Contains(t, verdict.GetReason(), "no platform anchor yet")
		})
	}
}

// A certificate for a CA's new key, signed with its old key, carries the CA's
// name twice and is not the root.
func TestGetIDevIDChain_SelfIssuedIsNotTheRoot(t *testing.T) {
	issue := func(serial int64, cn string, key *ecdsa.PrivateKey, parent *x509.Certificate, signer *ecdsa.PrivateKey) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	var keys [3]*ecdsa.PrivateKey
	for i := range keys {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		keys[i] = key
	}
	root := issue(1, "Root", keys[0], nil, keys[0])
	rollover := issue(2, "Root", keys[1], root, keys[0])
	device := issue(3, "device-1", keys[2], rollover, keys[1])
	f := newChainFixture(t)
	f.trustRoots(t, root)

	require.NoError(t, f.install(pemCertificates(device, rollover)))
	verdict := f.chain(t, device, rollover)
	assert.Equal(t, platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_INCOMPLETE, verdict.GetStatus(), verdict.GetReason())
	assert.EqualValues(t, 3, verdict.GetPosition())

	require.NoError(t, f.install(pemCertificates(device, rollover, root)))
	verdict = f.chain(t, device, rollover, root)
	assert.Equal(t, platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_VALID, verdict.GetStatus(), verdict.GetReason())
}

func TestREST_IDevIDGetChain_GoClientReadsIt(t *testing.T) {
	f := newValidChainFixture(t)
	s := newTestRESTServerForPhase35(t)
	s.SetIDevIDService(f.svc)
	s.SetIDevIDChainHandler(restapi.NewScopeGuard(scopedTokenValidator{scopes: []string{"idevid:read"}}, nil, nil))
	a := connectPhase35REST(t, s.router)
	a.SetToken("token")

	resp, err := platformv1.NewIDevIDServiceClient(a.Connection()).GetIDevIDChain(context.Background(), &platformv1.GetIDevIDChainRequest{})

	require.NoError(t, err)
	f.assertValidChain(t, resp)
	want, err := f.svc.GetIDevIDChain(context.Background(), &platformv1.GetIDevIDChainRequest{})
	require.NoError(t, err)
	for i, cert := range want.GetCertificates() {
		assert.Equal(t, string(cert.GetPem()), string(resp.GetCertificates()[i].GetPem()))
	}
}
