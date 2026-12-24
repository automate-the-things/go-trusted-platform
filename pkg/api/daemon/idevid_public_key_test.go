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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"testing"

	"github.com/google/go-tpm/tpm2"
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
		text, err := encodePublicKeyPEM(area)
		require.NoError(t, err)
		assert.True(t, want.Equal(parsePublicKeyBlock(t, text)))
	})

	t.Run("RSA", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		text, err := encodePublicKeyPEM(tpm2.TPMTPublic{
			Type:       tpm2.TPMAlgRSA,
			NameAlg:    tpm2.TPMAlgSHA256,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{KeyBits: 2048}),
			Unique:     tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: key.N.Bytes()}),
		})
		require.NoError(t, err)
		assert.True(t, key.PublicKey.Equal(parsePublicKeyBlock(t, text)))
	})

	t.Run("no public area", func(t *testing.T) {
		text, err := encodePublicKeyPEM(tpm2.TPMTPublic{})
		require.NoError(t, err)
		assert.Empty(t, text)
	})

	t.Run("unsupported key type", func(t *testing.T) {
		text, err := encodePublicKeyPEM(tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash})
		require.Error(t, err)
		assert.Empty(t, text)
	})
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
