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

package issuance

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

type wantAttrs struct {
	alg   x509.PublicKeyAlgorithm
	curve elliptic.Curve
	size  int
}

func checkAttrs(t *testing.T, got *xkmssdk.KeyAttributes, want wantAttrs) {
	t.Helper()
	if got.CN != "cn" || got.StoreType != xkmssdk.StoreSoftware || got.KeyType != xkmssdk.KeyTypeTLS {
		t.Fatalf("CN/store/type = %q/%v/%v", got.CN, got.StoreType, got.KeyType)
	}
	if got.KeyAlgorithm != want.alg {
		t.Fatalf("KeyAlgorithm = %v, want %v", got.KeyAlgorithm, want.alg)
	}
	switch {
	case want.curve != nil:
		if got.ECCAttributes == nil || got.ECCAttributes.Curve != want.curve || got.RSAAttributes != nil {
			t.Fatalf("ECC attributes = %+v / RSA %+v, want curve %s", got.ECCAttributes, got.RSAAttributes, want.curve.Params().Name)
		}
	case want.size != 0:
		if got.RSAAttributes == nil || got.RSAAttributes.KeySize != want.size || got.ECCAttributes != nil {
			t.Fatalf("RSA attributes = %+v / ECC %+v, want size %d", got.RSAAttributes, got.ECCAttributes, want.size)
		}
	default:
		if got.ECCAttributes != nil || got.RSAAttributes != nil {
			t.Fatalf("Ed25519 carries ECC %+v / RSA %+v", got.ECCAttributes, got.RSAAttributes)
		}
	}
}

func TestKeyAttributesEveryProtoAlgorithm(t *testing.T) {
	t.Parallel()
	cases := map[platformv1.KeyAlgorithm]wantAttrs{
		platformv1.KeyAlgorithm_KEY_ALGORITHM_UNSPECIFIED: {alg: x509.ECDSA, curve: elliptic.P256()},
		platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_2048:    {alg: x509.RSA, size: 2048},
		platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_3072:    {alg: x509.RSA, size: 3072},
		platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_4096:    {alg: x509.RSA, size: 4096},
		platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256:  {alg: x509.ECDSA, curve: elliptic.P256()},
		platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P384:  {alg: x509.ECDSA, curve: elliptic.P384()},
		platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P521:  {alg: x509.ECDSA, curve: elliptic.P521()},
		platformv1.KeyAlgorithm_KEY_ALGORITHM_ED25519:     {alg: x509.Ed25519},
	}
	for alg, want := range cases {
		t.Run(alg.String(), func(t *testing.T) {
			t.Parallel()
			checkAttrs(t, KeyAttributes("cn", alg, xkmssdk.StoreSoftware), want)
		})
	}
}

func TestKeyAttributesForName(t *testing.T) {
	t.Parallel()
	cases := map[string]wantAttrs{
		"":           {alg: x509.ECDSA, curve: elliptic.P256()},
		"ECDSA":      {alg: x509.ECDSA, curve: elliptic.P256()},
		"ec":         {alg: x509.ECDSA, curve: elliptic.P256()},
		"ECDSA-P384": {alg: x509.ECDSA, curve: elliptic.P384()},
		"P521":       {alg: x509.ECDSA, curve: elliptic.P521()},
		"RSA":        {alg: x509.RSA, size: 2048},
		"RSA-3072":   {alg: x509.RSA, size: 3072},
		"rsa4096":    {alg: x509.RSA, size: 4096},
		"Ed25519":    {alg: x509.Ed25519},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkAttrs(t, KeyAttributesForName("cn", name, xkmssdk.StoreSoftware), want)
		})
	}
}

func TestKeyAttributesForPublicKey(t *testing.T) {
	t.Parallel()
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	checkAttrs(t, KeyAttributesForPublicKey("cn", &ec.PublicKey, xkmssdk.StoreSoftware), wantAttrs{alg: x509.ECDSA, curve: elliptic.P384()})
	checkAttrs(t, KeyAttributesForPublicKey("cn", &rk.PublicKey, xkmssdk.StoreSoftware), wantAttrs{alg: x509.RSA, size: 2048})
	checkAttrs(t, KeyAttributesForPublicKey("cn", ed, xkmssdk.StoreSoftware), wantAttrs{alg: x509.Ed25519})
	checkAttrs(t, KeyAttributesForPublicKey("cn", nil, xkmssdk.StoreSoftware), wantAttrs{alg: x509.ECDSA, curve: elliptic.P256()})
}
