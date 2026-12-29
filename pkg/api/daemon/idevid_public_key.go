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

package daemon

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	tpmgo "github.com/google/go-tpm/tpm2"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// errEmptyRSAModulus refuses an RSA public area without a modulus, which
// would otherwise encode as a well-formed key of zero bits.
var errEmptyRSAModulus = errors.New("the RSA public area has no modulus")

// encodePublicKeyPEM returns the public key of a device identity key as a PEM
// "PUBLIC KEY" block (PKIX). It fails with ErrDevicePublicKeyUnavailable when
// the attributes yield no key.
func encodePublicKeyPEM(attrs *xkmssdk.KeyAttributes) (string, error) {
	_, der, err := devicePublicKey(attrs)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// devicePublicKeyAlgorithm names the algorithm of a device identity key, for
// example "ECDSA-P256" or "RSA-2048". The name is read from the key itself, never
// from the request; it is empty when the attributes yield no key.
func devicePublicKeyAlgorithm(attrs *xkmssdk.KeyAttributes) string {
	key, _, err := devicePublicKey(attrs)
	if err != nil {
		return ""
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA-P%d", k.Curve.Params().BitSize)
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	default:
		return ""
	}
}

// devicePublicKey returns the public key of a device identity key and its PKIX
// DER. The TPM public area is read first; attributes without a usable one can
// carry the key as PKIX DER in PublicKeyBytes instead.
func devicePublicKey(attrs *xkmssdk.KeyAttributes) (crypto.PublicKey, []byte, error) {
	if attrs == nil || attrs.TPMAttributes == nil {
		return nil, nil, ErrDevicePublicKeyUnavailable{}
	}

	var areaErr, derErr error
	if area := attrs.TPMAttributes.Public; area.Type != 0 {
		key, der, err := publicAreaKey(area)
		if err == nil {
			return key, der, nil
		}
		areaErr = err
	}
	if der := attrs.TPMAttributes.PublicKeyBytes; len(der) > 0 {
		key, err := x509.ParsePKIXPublicKey(der)
		if err == nil {
			return key, der, nil
		}
		derErr = err
	}
	return nil, nil, ErrDevicePublicKeyUnavailable{Cause: errors.Join(areaErr, derErr)}
}

// publicAreaKey returns the public key of a TPM public area and its PKIX DER.
func publicAreaKey(area tpmgo.TPMTPublic) (crypto.PublicKey, []byte, error) {
	key, err := tpmgo.Pub(area)
	if err != nil {
		return nil, nil, err
	}
	if rsaKey, ok := key.(*rsa.PublicKey); ok && rsaKey.N.Sign() == 0 {
		return nil, nil, errEmptyRSAModulus
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, der, nil
}
