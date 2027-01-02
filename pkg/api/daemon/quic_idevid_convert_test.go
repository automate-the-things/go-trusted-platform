// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.

package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestCoverageFinalContainsIDevIDErrorPattern(t *testing.T) {
	t.Parallel()

	if !containsIDevIDErrorPattern("idevid not found error", "not found") {
		t.Error("should find pattern")
	}
	if containsIDevIDErrorPattern("ok", "not found") {
		t.Error("should not find pattern")
	}
}

func TestCoverageFinalCertToQUIC(t *testing.T) {
	t.Parallel()

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		if certToQUIC(nil) != nil {
			t.Error("expected nil")
		}
	})

	t.Run("valid_cert", func(t *testing.T) {
		t.Parallel()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "test-idevid"},
			Issuer:       pkix.Name{CommonName: "test-issuer"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			t.Fatal(err)
		}

		result := certToQUIC(cert)
		if result == nil {
			t.Fatal("expected non-nil result")
		}
		if result.SubjectCN != "test-idevid" {
			t.Errorf("SubjectCN = %q", result.SubjectCN)
		}
		if result.PEM == "" {
			t.Error("PEM should not be empty")
		}
		if result.Fingerprint == "" {
			t.Error("Fingerprint should not be empty")
		}
	})
}
