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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"strings"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// KeyAttributes returns the full attributes of the TLS key the CA generates
// for an issued certificate: the algorithm plus its ECC curve or RSA key
// size. The CA records them with the issued key and needs them again to
// delete the key on revocation, so the curve or size must always be set.
// An unspecified (or unknown) algorithm is ECDSA P-256.
func KeyAttributes(cn string, alg platformv1.KeyAlgorithm, store xkmssdk.StoreType) *xkmssdk.KeyAttributes {
	attrs := &xkmssdk.KeyAttributes{CN: cn, StoreType: store, KeyType: xkmssdk.KeyTypeTLS}
	switch alg {
	case platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_2048:
		setRSA(attrs, 2048)
	case platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_3072:
		setRSA(attrs, 3072)
	case platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_4096:
		setRSA(attrs, 4096)
	case platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P384:
		setECC(attrs, elliptic.P384())
	case platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P521:
		setECC(attrs, elliptic.P521())
	case platformv1.KeyAlgorithm_KEY_ALGORITHM_ED25519:
		attrs.KeyAlgorithm = x509.Ed25519
	default:
		setECC(attrs, elliptic.P256())
	}
	return attrs
}

// KeyAttributesForName is KeyAttributes for the algorithm names the QUIC
// and REST transports accept ("RSA-3072", "P384", "ED25519", ...). A bare
// "RSA" is RSA 2048 and a bare "ECDSA"/"EC"/"" is ECDSA P-256.
func KeyAttributesForName(cn, name string, store xkmssdk.StoreType) *xkmssdk.KeyAttributes {
	return KeyAttributes(cn, keyAlgorithmByName(name), store)
}

// KeyAttributesForPublicKey is KeyAttributes for a key of the same
// algorithm, curve and size as pub, as a renewal re-issues. A key of no
// known type is ECDSA P-256.
func KeyAttributesForPublicKey(cn string, pub crypto.PublicKey, store xkmssdk.StoreType) *xkmssdk.KeyAttributes {
	attrs := &xkmssdk.KeyAttributes{CN: cn, StoreType: store, KeyType: xkmssdk.KeyTypeTLS}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		setRSA(attrs, k.N.BitLen())
	case *ecdsa.PublicKey:
		setECC(attrs, k.Curve)
	case ed25519.PublicKey:
		attrs.KeyAlgorithm = x509.Ed25519
	default:
		setECC(attrs, elliptic.P256())
	}
	return attrs
}

func keyAlgorithmByName(name string) platformv1.KeyAlgorithm {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "RSA", "RSA2048", "RSA-2048", "RSA_2048":
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_2048
	case "RSA3072", "RSA-3072", "RSA_3072":
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_3072
	case "RSA4096", "RSA-4096", "RSA_4096":
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_4096
	case "ECDSA-P384", "ECDSAP384", "ECDSA_P384", "P384", "P-384":
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P384
	case "ECDSA-P521", "ECDSAP521", "ECDSA_P521", "P521", "P-521":
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P521
	case "ED25519":
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_ED25519
	default:
		return platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256
	}
}

func setRSA(attrs *xkmssdk.KeyAttributes, size int) {
	attrs.KeyAlgorithm = x509.RSA
	attrs.RSAAttributes = &xkmssdk.RSAAttributes{KeySize: size}
}

func setECC(attrs *xkmssdk.KeyAttributes, curve elliptic.Curve) {
	attrs.KeyAlgorithm = x509.ECDSA
	attrs.ECCAttributes = &xkmssdk.ECCAttributes{Curve: curve}
}
