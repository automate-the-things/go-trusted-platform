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

package dns

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	ddbcrypto "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	xkmsadapter "github.com/jeremyhahn/go-trusted-platform/internal/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signLikeService signs data with key as a key service does: it hashes data
// first unless the caller says that is done. An Ed25519 key signs its input
// as the message.
func signLikeService(key crypto.Signer, data []byte, hash crypto.Hash, hashed bool) ([]byte, error) {
	if !hashed {
		h := hash.New()
		h.Write(data)
		data = h.Sum(nil)
	}
	if _, ok := key.(ed25519.PrivateKey); ok {
		hash = crypto.Hash(0)
	}
	return key.Sign(rand.Reader, data, hash)
}

// The three levels of a QuicBaaS client whose Crypto service holds one key.
type (
	signingClient struct {
		quicbaas.Client
		key crypto.Signer
	}
	signingSecurity struct {
		quicbaas.SecurityService
		key crypto.Signer
	}
	signingCrypto struct {
		quicbaas.CryptoClient
		key crypto.Signer
	}
)

func (c signingClient) Security() quicbaas.SecurityService { return signingSecurity{key: c.key} }
func (s signingSecurity) Crypto() quicbaas.CryptoClient    { return signingCrypto{key: s.key} }

// Sign hashes the data of every key type unless PreHashed is set, as the
// QuicBaaS crypto service does.
func (c signingCrypto) Sign(_ context.Context, req *ddbcrypto.SignRequest) (*ddbcrypto.SignResponse, error) {
	hash := map[ddbcrypto.HashAlgorithm]crypto.Hash{
		ddbcrypto.HashSHA256: crypto.SHA256,
		ddbcrypto.HashSHA384: crypto.SHA384,
		ddbcrypto.HashSHA512: crypto.SHA512,
	}[req.HashAlg]
	sig, err := signLikeService(c.key, req.Data, hash, req.PreHashed)
	return &ddbcrypto.SignResponse{Signature: sig}, err
}

// signingXKMS is an embedded XKMS service that holds one key.
type signingXKMS struct {
	xkmssdk.XKMSServicer
	key crypto.Signer
}

// Sign hashes the data unless DataIsDigest is set, except for Ed25519, as the
// XKMS service does.
func (s signingXKMS) Sign(_ context.Context, req *xkmssdk.SignRequest) (*xkmssdk.SignResponse, error) {
	hash := map[string]crypto.Hash{
		"SHA256": crypto.SHA256,
		"SHA384": crypto.SHA384,
		"SHA512": crypto.SHA512,
	}[req.Hash]
	_, isEd25519 := s.key.(ed25519.PrivateKey)
	sig, err := signLikeService(s.key, req.Data, hash, req.DataIsDigest || isEd25519)
	return &xkmssdk.SignResponse{Signature: sig}, err
}

// TestKeyServiceSigners_SignaturesVerify proves an RRSIG made through either
// key service verifies with the zone's DNSKEY, for every algorithm the key
// stores generate: a digest the service hashes again does not verify.
func TestKeyServiceSigners_SignaturesVerify(t *testing.T) {
	rsaKey, err := sharedRSAKey()
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	signers := map[string]func(*testing.T, crypto.Signer) crypto.Signer{
		"quicbaas": func(_ *testing.T, key crypto.Signer) crypto.Signer {
			return &quicbaasKMSSigner{client: signingClient{key: key}, keyID: "zsk", publicKey: key.Public()}
		},
		"xkms": func(t *testing.T, key crypto.Signer) crypto.Signer {
			adapter, err := xkmsadapter.NewAdapter(
				&xkmsadapter.Config{Transport: xkmsadapter.TransportEmbedded}, logging.DefaultLogger())
			require.NoError(t, err)
			require.NoError(t, adapter.Start(context.Background(), signingXKMS{key: key}))
			return &xkmsSigner{adapter: adapter, backend: "software", keyID: "zsk", publicKey: key.Public()}
		},
	}
	keys := map[uint8]crypto.Signer{
		dns.RSASHA256:       rsaKey,
		dns.RSASHA512:       rsaKey,
		dns.ECDSAP256SHA256: p256,
		dns.ECDSAP384SHA384: p384,
		dns.ED25519:         ed,
	}

	for service, newSigner := range signers {
		for algorithm, key := range keys {
			t.Run(service+"/"+dns.AlgorithmToString[algorithm], func(t *testing.T) {
				dnskey, err := buildDNSKEY("example.com.", key.Public(), algorithm, dns.ZONE)
				require.NoError(t, err)
				rrset := []dns.RR{mustA("www.example.com.", "192.0.2.1")}
				rrsig := &dns.RRSIG{
					Algorithm:  algorithm,
					Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
					Expiration: uint32(time.Now().Add(time.Hour).Unix()),
					KeyTag:     dnskey.KeyTag(),
					SignerName: "example.com.",
				}

				require.NoError(t, rrsig.Sign(newSigner(t, key), rrset))

				assert.NoError(t, rrsig.Verify(dnskey, rrset))
			})
		}
	}
}
