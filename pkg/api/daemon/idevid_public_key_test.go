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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"testing"

	"github.com/google/go-tpm/tpm2"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newECCPublicArea returns a fresh P-256 key and the TPM public area of it.
func newECCPublicArea(t *testing.T) (*ecdsa.PublicKey, tpm2.TPMTPublic) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	// The uncompressed point: 0x04, then X and Y of 32 bytes each.
	point, err := key.PublicKey.Bytes()
	require.NoError(t, err)
	require.Len(t, point, 65)
	return &key.PublicKey, tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: point[1:33]},
			Y: tpm2.TPM2BECCParameter{Buffer: point[33:]},
		}),
	}
}

// newRSAPublicArea returns a fresh RSA-2048 key and the TPM public area of it.
func newRSAPublicArea(t *testing.T) (*rsa.PublicKey, tpm2.TPMTPublic) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return &key.PublicKey, tpm2.TPMTPublic{
		Type:       tpm2.TPMAlgRSA,
		NameAlg:    tpm2.TPMAlgSHA256,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{KeyBits: 2048}),
		Unique:     tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: key.N.Bytes()}),
	}
}

// keyWithPublicArea returns the attributes of a key with the public area.
func keyWithPublicArea(area tpm2.TPMTPublic) *xkmssdk.KeyAttributes {
	return &xkmssdk.KeyAttributes{TPMAttributes: &xkmssdk.TPMAttributes{Public: area}}
}

// testDeviceKeyDER is the PKIX DER of one P-256 key, for the test TPMs that
// only need their keys to have a public key.
var testDeviceKeyDER = sync.OnceValue(func() []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		panic(err)
	}
	return der
})

// parsePublicKeyBlock parses a reply's public_key_pem.
func parsePublicKeyBlock(t *testing.T, text string) crypto.PublicKey {
	t.Helper()
	block, rest := pem.Decode([]byte(text))
	require.NotNil(t, block, "the reply carries no PEM public key")
	assert.Empty(t, rest)
	assert.Equal(t, "PUBLIC KEY", block.Type)
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	return key
}

// newKeyedIDevIDTestTPM returns a test TPM whose IDevID and IAK carry public
// areas, with the public key of each.
func newKeyedIDevIDTestTPM(t *testing.T) (tpm *idevIDTestTPM, idevid, iak *ecdsa.PublicKey) {
	t.Helper()
	tpm = newIDevIDTestTPM()
	idevid, idevidArea := newECCPublicArea(t)
	iak, iakArea := newECCPublicArea(t)
	tpm.idevidAttributesResult.TPMAttributes.Public = idevidArea
	tpm.createIDevIDResult.TPMAttributes.Public = idevidArea
	tpm.iakAttributesResult.TPMAttributes.Public = iakArea
	tpm.createIAKResult.TPMAttributes.Public = iakArea
	return tpm, idevid, iak
}

func TestEncodePublicKeyPEM_PublicAreas(t *testing.T) {
	t.Run("ECC", func(t *testing.T) {
		want, area := newECCPublicArea(t)
		text, err := encodePublicKeyPEM(keyWithPublicArea(area))
		require.NoError(t, err)
		assert.True(t, want.Equal(parsePublicKeyBlock(t, text)))
	})

	t.Run("RSA", func(t *testing.T) {
		want, area := newRSAPublicArea(t)
		text, err := encodePublicKeyPEM(keyWithPublicArea(area))
		require.NoError(t, err)
		assert.True(t, want.Equal(parsePublicKeyBlock(t, text)))
	})

	// The attributes can carry the key as PKIX DER instead of a public area.
	t.Run("PKIX DER", func(t *testing.T) {
		want, _ := newECCPublicArea(t)
		der, err := x509.MarshalPKIXPublicKey(want)
		require.NoError(t, err)
		for name, area := range map[string]tpm2.TPMTPublic{
			"without a public area":        {},
			"with an unusable public area": {Type: tpm2.TPMAlgKeyedHash},
		} {
			attrs := keyWithPublicArea(area)
			attrs.TPMAttributes.PublicKeyBytes = der
			text, err := encodePublicKeyPEM(attrs)
			require.NoError(t, err, name)
			assert.True(t, want.Equal(parsePublicKeyBlock(t, text)), name)
		}
	})

	t.Run("no usable key", func(t *testing.T) {
		badDER := keyWithPublicArea(tpm2.TPMTPublic{})
		badDER.TPMAttributes.PublicKeyBytes = []byte("not a key")
		_, noModulus := newRSAPublicArea(t)
		noModulus.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{})

		for name, attrs := range map[string]*xkmssdk.KeyAttributes{
			"nil attributes":       nil,
			"no TPM attributes":    {},
			"no representation":    keyWithPublicArea(tpm2.TPMTPublic{}),
			"malformed DER":        badDER,
			"unsupported key type": keyWithPublicArea(tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash}),
			"RSA without modulus":  keyWithPublicArea(noModulus),
		} {
			text, err := encodePublicKeyPEM(attrs)
			var unavailable ErrDevicePublicKeyUnavailable
			require.ErrorAs(t, err, &unavailable, name)
			assert.Empty(t, text, name)
		}
	})
}

// A key without a public key is an encoding error on QUIC, never StatusOK with
// an empty key.
func TestQUICDeviceKeys_MissingPublicKeyIsAnError(t *testing.T) {
	tpm := newIDevIDTestTPM()
	handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICTPM2Service(tpm))
	for _, opcode := range []byte{quicwire.OpIDevIDInfo, quicwire.OpIAKInfo, quicwire.OpIDevIDGenerate} {
		resp := handler.HandleRequest(context.Background(), &quicwire.Request{Opcode: opcode})
		assert.Equal(t, quicwire.StatusInternalError, resp.Status, "opcode %#x", opcode)
	}

	// A held IAK is refused, so generating one runs on a TPM without it.
	tpm.iakAttributesErr = errors.New("IAK not found")
	resp := handler.HandleRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpIAKGenerate})
	assert.Equal(t, quicwire.StatusInternalError, resp.Status, "IAK generate")
	assert.Equal(t, 2, tpm.createIAKCalls, "the IAK is created before its missing key is refused")
}

// Generating an IDevID needs the EK certificate. When it cannot be read every
// transport refuses before it creates the IAK, so the TPM is left unchanged.
func TestIDevIDGenerate_ReadsEKCertificateBeforeCreatingKeys(t *testing.T) {
	transports := map[string]func(t *testing.T, tpm *idevIDTestTPM) (ok bool){
		"gRPC": func(t *testing.T, tpm *idevIDTestTPM) bool {
			svc := createIDevIDTestService(t)
			svc.SetTPM2Service(tpm)
			_, err := svc.GenerateIDevID(context.Background(), &platformv1.GenerateIDevIDRequest{})
			return err == nil
		},
		"QUIC": func(t *testing.T, tpm *idevIDTestTPM) bool {
			handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICTPM2Service(tpm))
			resp := handler.HandleRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpIDevIDGenerate})
			return resp.Status == quicwire.StatusOK
		},
		"REST": func(t *testing.T, tpm *idevIDTestTPM) bool {
			server := createTestRESTServer(t, nil)
			server.SetTPM2Service(tpm)
			rr := executeRESTRequest(t, server, http.MethodPost, "/api/v1/tpm/idevid/generate", IDevIDGenerateRESTRequest{})
			return rr.Code == http.StatusOK
		},
	}
	for name, generate := range transports {
		t.Run(name, func(t *testing.T) {
			tpm, _, _ := newKeyedIDevIDTestTPM(t)
			// The fake refuses any certificate but the TPM's own.
			assert.True(t, generate(t, tpm), "the EK certificate is passed to CreateIDevID")
			assert.Equal(t, 1, tpm.createIAKCalls)

			tpm, _, _ = newKeyedIDevIDTestTPM(t)
			tpm.ekCertErr = errors.New("EK certificate not found")
			assert.False(t, generate(t, tpm), "generation succeeded without an EK certificate")
			assert.Zero(t, tpm.createIAKCalls, "the IAK was created before the EK certificate was read")
		})
	}
}

func TestIDevIDGRPCService_InfoCarriesPublicKey(t *testing.T) {
	tpm, idevid, iak := newKeyedIDevIDTestTPM(t)
	svc := createIDevIDTestService(t)
	svc.SetTPM2Service(tpm)

	idevidInfo, err := svc.GetIDevIDInfo(context.Background(), &platformv1.GetIDevIDInfoRequest{})
	require.NoError(t, err)
	assert.True(t, idevid.Equal(parsePublicKeyBlock(t, string(idevidInfo.GetKeyInfo().GetPublicKeyPem()))))

	iakInfo, err := svc.GetIAKInfo(context.Background(), &platformv1.GetIAKInfoRequest{})
	require.NoError(t, err)
	assert.True(t, iak.Equal(parsePublicKeyBlock(t, string(iakInfo.GetKeyInfo().GetPublicKeyPem()))))
}

func TestQUICDeviceKeys_CarryPublicKey(t *testing.T) {
	tpm, idevid, iak := newKeyedIDevIDTestTPM(t)
	handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICTPM2Service(tpm))

	call := func(t *testing.T, opcode byte, reply interface{}) {
		t.Helper()
		resp := handler.HandleRequest(context.Background(), &quicwire.Request{Opcode: opcode})
		require.Equal(t, quicwire.StatusOK, resp.Status)
		require.NoError(t, quicwire.DecodePayload(resp.Payload, reply))
	}

	var idevidInfo IDevIDInfoResponse
	call(t, quicwire.OpIDevIDInfo, &idevidInfo)
	assert.True(t, idevid.Equal(parsePublicKeyBlock(t, idevidInfo.PublicKey)))

	var iakInfo IAKInfoResponse
	call(t, quicwire.OpIAKInfo, &iakInfo)
	assert.True(t, iak.Equal(parsePublicKeyBlock(t, iakInfo.PublicKey)))

	// A held IAK is refused, so the generate calls run on a TPM without one.
	tpm.iakAttributesErr = errors.New("IAK not found")

	var idevidGen IDevIDGenerateResponse
	call(t, quicwire.OpIDevIDGenerate, &idevidGen)
	assert.True(t, idevid.Equal(parsePublicKeyBlock(t, idevidGen.PublicKey)))

	var iakGen IAKGenerateResponse
	call(t, quicwire.OpIAKGenerate, &iakGen)
	assert.True(t, iak.Equal(parsePublicKeyBlock(t, iakGen.PublicKey)))
}

func TestRESTDeviceKeys_CarryPublicKey(t *testing.T) {
	tpm, idevid, iak := newKeyedIDevIDTestTPM(t)
	server := createTestRESTServer(t, nil)
	server.SetTPM2Service(tpm)

	tests := []struct {
		name, method, path string
		body               interface{}
		want               *ecdsa.PublicKey
	}{
		{"IDevID info", http.MethodGet, "/api/v1/tpm/idevid", nil, idevid},
		{"IAK info", http.MethodGet, "/api/v1/tpm/iak", nil, iak},
		{"IDevID generate", http.MethodPost, "/api/v1/tpm/idevid/generate", IDevIDGenerateRESTRequest{}, idevid},
		{"IAK generate", http.MethodPost, "/api/v1/tpm/iak/generate", IAKGenerateRESTRequest{}, iak},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.method == http.MethodPost {
				// The generate calls run on a TPM that holds no IAK yet.
				tpm.iakAttributesErr = errors.New("IAK not found")
			}
			rr := executeRESTRequest(t, server, tt.method, tt.path, tt.body)
			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

			var reply struct {
				PublicKeyPEM string `json:"public_key_pem"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &reply))
			assert.True(t, tt.want.Equal(parsePublicKeyBlock(t, reply.PublicKeyPEM)))
		})
	}
}

// deviceKeyRESTCalls are the REST calls whose reply describes a device key. The
// generate calls ask for ECDSA P-256.
var deviceKeyRESTCalls = []struct {
	name, method, path string
	body               interface{}
}{
	{"IDevID info", http.MethodGet, "/api/v1/tpm/idevid", nil},
	{"IAK info", http.MethodGet, "/api/v1/tpm/iak", nil},
	{"IDevID generate", http.MethodPost, "/api/v1/tpm/idevid/generate", IDevIDGenerateRESTRequest{Algorithm: "ecdsa-p256"}},
	{"IAK generate", http.MethodPost, "/api/v1/tpm/iak/generate", IAKGenerateRESTRequest{Algorithm: "ecdsa-p256"}},
}

// newAreaIDevIDTestTPM returns a test TPM whose IDevID and IAK all have the
// public area.
func newAreaIDevIDTestTPM(area tpm2.TPMTPublic) *idevIDTestTPM {
	tpm := newIDevIDTestTPM()
	for _, attrs := range []*xkmssdk.KeyAttributes{
		tpm.idevidAttributesResult, tpm.createIDevIDResult, tpm.iakAttributesResult, tpm.createIAKResult,
	} {
		attrs.TPMAttributes.Public = area
	}
	return tpm
}

func TestDevicePublicKeyAlgorithm(t *testing.T) {
	_, p256 := newECCPublicArea(t)
	_, rsa2048 := newRSAPublicArea(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p384DER, err := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	require.NoError(t, err)
	p384Attrs := keyWithPublicArea(tpm2.TPMTPublic{})
	p384Attrs.TPMAttributes.PublicKeyBytes = p384DER

	assert.Equal(t, "ECDSA-P256", devicePublicKeyAlgorithm(keyWithPublicArea(p256)))
	assert.Equal(t, "ECDSA-P384", devicePublicKeyAlgorithm(p384Attrs))
	assert.Equal(t, "RSA-2048", devicePublicKeyAlgorithm(keyWithPublicArea(rsa2048)))
	assert.Empty(t, devicePublicKeyAlgorithm(keyWithPublicArea(tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash})))
	assert.Empty(t, devicePublicKeyAlgorithm(nil))
}

// Every reply names the algorithm of the key it carries: an RSA key is reported
// as RSA, also when the generate request asked for ECDSA.
func TestDeviceKeys_AlgorithmIsReadFromTheKey(t *testing.T) {
	want, area := newRSAPublicArea(t)

	t.Run("gRPC", func(t *testing.T) {
		svc := createIDevIDTestService(t)
		svc.SetTPM2Service(newAreaIDevIDTestTPM(area))

		idevidInfo, err := svc.GetIDevIDInfo(context.Background(), &platformv1.GetIDevIDInfoRequest{})
		require.NoError(t, err)
		iakInfo, err := svc.GetIAKInfo(context.Background(), &platformv1.GetIAKInfoRequest{})
		require.NoError(t, err)
		for name, info := range map[string]*platformv1.DeviceKeyInfo{
			"IDevID": idevidInfo.GetKeyInfo(),
			"IAK":    iakInfo.GetKeyInfo(),
		} {
			assert.Equal(t, platformv1.DeviceKeyAlgorithm_DEVICE_KEY_ALGORITHM_RSA_2048, info.GetAlgorithm(), name)
			assert.True(t, want.Equal(parsePublicKeyBlock(t, string(info.GetPublicKeyPem()))), name)
		}
	})

	t.Run("QUIC", func(t *testing.T) {
		tpm := newAreaIDevIDTestTPM(area)
		handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICTPM2Service(tpm))
		call := func(opcode byte, request, reply interface{}) {
			t.Helper()
			req := &quicwire.Request{Opcode: opcode}
			if request != nil {
				payload, err := quicwire.EncodePayload(request)
				require.NoError(t, err)
				req.Payload = payload
			}
			resp := handler.HandleRequest(context.Background(), req)
			require.Equal(t, quicwire.StatusOK, resp.Status, "opcode %#x", opcode)
			require.NoError(t, quicwire.DecodePayload(resp.Payload, reply))
		}

		var idevidInfo IDevIDInfoResponse
		call(quicwire.OpIDevIDInfo, nil, &idevidInfo)
		assert.Equal(t, "RSA-2048", idevidInfo.Algorithm)
		assert.True(t, want.Equal(parsePublicKeyBlock(t, idevidInfo.PublicKey)))

		var iakInfo IAKInfoResponse
		call(quicwire.OpIAKInfo, nil, &iakInfo)
		assert.Equal(t, "RSA-2048", iakInfo.Algorithm)
		assert.True(t, want.Equal(parsePublicKeyBlock(t, iakInfo.PublicKey)))

		// A held IAK is refused, so the generate calls run on a TPM without one.
		tpm.iakAttributesErr = errors.New("IAK not found")

		var idevidGen IDevIDGenerateResponse
		call(quicwire.OpIDevIDGenerate, &IDevIDGenerateRequest{Algorithm: "ecdsa-p256"}, &idevidGen)
		assert.Equal(t, "RSA-2048", idevidGen.Algorithm)
		assert.True(t, want.Equal(parsePublicKeyBlock(t, idevidGen.PublicKey)))

		var iakGen IAKGenerateResponse
		call(quicwire.OpIAKGenerate, &IAKGenerateRequest{Algorithm: "ecdsa-p256"}, &iakGen)
		assert.Equal(t, "RSA-2048", iakGen.Algorithm)
		assert.True(t, want.Equal(parsePublicKeyBlock(t, iakGen.PublicKey)))
	})

	t.Run("REST", func(t *testing.T) {
		server := createTestRESTServer(t, nil)
		tpm := newAreaIDevIDTestTPM(area)
		server.SetTPM2Service(tpm)
		for _, tt := range deviceKeyRESTCalls {
			// A held IAK is refused, so the generate calls run on a TPM without one.
			tpm.iakAttributesErr = nil
			if tt.method == http.MethodPost {
				tpm.iakAttributesErr = errors.New("IAK not found")
			}
			rr := executeRESTRequest(t, server, tt.method, tt.path, tt.body)
			require.Equal(t, http.StatusOK, rr.Code, "%s: %s", tt.name, rr.Body)

			var reply struct {
				Algorithm    string `json:"algorithm"`
				PublicKeyPEM string `json:"public_key_pem"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &reply), tt.name)
			assert.Equal(t, "RSA-2048", reply.Algorithm, tt.name)
			assert.True(t, want.Equal(parsePublicKeyBlock(t, reply.PublicKeyPEM)), tt.name)
		}
	})
}

// A key whose public area is of an unsupported type is an error on QUIC. gRPC
// and REST still name its handle, without a public key or an algorithm, and
// REST logs why.
func TestDeviceKeys_UnsupportedPublicArea(t *testing.T) {
	area := tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash}

	t.Run("gRPC", func(t *testing.T) {
		svc := createIDevIDTestService(t)
		svc.SetTPM2Service(newAreaIDevIDTestTPM(area))

		idevidInfo, err := svc.GetIDevIDInfo(context.Background(), &platformv1.GetIDevIDInfoRequest{})
		require.NoError(t, err)
		assert.Equal(t, uint32(0x81000002), idevidInfo.GetKeyInfo().GetHandle())
		iakInfo, err := svc.GetIAKInfo(context.Background(), &platformv1.GetIAKInfoRequest{})
		require.NoError(t, err)
		assert.Equal(t, uint32(0x81000001), iakInfo.GetKeyInfo().GetHandle())
		for name, info := range map[string]*platformv1.DeviceKeyInfo{
			"IDevID": idevidInfo.GetKeyInfo(),
			"IAK":    iakInfo.GetKeyInfo(),
		} {
			assert.Empty(t, info.GetPublicKeyPem(), name)
			assert.Equal(t, platformv1.DeviceKeyAlgorithm_DEVICE_KEY_ALGORITHM_UNSPECIFIED, info.GetAlgorithm(), name)
		}
	})

	t.Run("QUIC", func(t *testing.T) {
		tpm := newAreaIDevIDTestTPM(area)
		handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICTPM2Service(tpm))
		refused := func(opcode byte) {
			t.Helper()
			resp := handler.HandleRequest(context.Background(), &quicwire.Request{Opcode: opcode})
			assert.Equal(t, quicwire.StatusInternalError, resp.Status, "opcode %#x", opcode)
		}
		refused(quicwire.OpIDevIDInfo)
		refused(quicwire.OpIAKInfo)
		// A held IAK is refused, so the generate calls run on a TPM without one.
		tpm.iakAttributesErr = errors.New("IAK not found")
		refused(quicwire.OpIDevIDGenerate)
		refused(quicwire.OpIAKGenerate)
	})

	t.Run("REST", func(t *testing.T) {
		server := createTestRESTServer(t, nil)
		tpm := newAreaIDevIDTestTPM(area)
		server.SetTPM2Service(tpm)
		var log bytes.Buffer
		server.logger = slog.New(slog.NewTextHandler(&log, nil))

		for _, tt := range deviceKeyRESTCalls {
			// A held IAK is refused, so the generate calls run on a TPM without one.
			tpm.iakAttributesErr = nil
			if tt.method == http.MethodPost {
				tpm.iakAttributesErr = errors.New("IAK not found")
			}
			log.Reset()
			rr := executeRESTRequest(t, server, tt.method, tt.path, tt.body)
			require.Equal(t, http.StatusOK, rr.Code, "%s: %s", tt.name, rr.Body)
			assert.Contains(t, log.String(), "Failed to encode device public key", tt.name)

			var reply map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &reply), tt.name)
			assert.Contains(t, string(reply["handle"]), "0x8100000", tt.name)
			if tt.method == http.MethodGet {
				assert.NotContains(t, reply, "public_key_pem", tt.name)
				assert.NotContains(t, reply, "algorithm", tt.name)
				continue
			}
			// The generate replies always carry both fields.
			assert.Equal(t, `""`, string(reply["public_key_pem"]), tt.name)
			assert.Equal(t, `""`, string(reply["algorithm"]), tt.name)
		}
	})
}
