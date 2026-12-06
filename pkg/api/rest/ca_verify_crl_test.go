package rest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// crlProdCA is a production CA whose published CRL is fixed and whose
// in-memory revocation lookup answers "not revoked": only the CRL knows.
type crlProdCA struct {
	*fakeProdCA
	crl []byte
}

func (c *crlProdCA) CRL(context.Context) ([]byte, error)         { return c.crl, nil }
func (c *crlProdCA) GenerateCRL(context.Context) ([]byte, error) { return c.crl, nil }
func (c *crlProdCA) IsRevoked(*big.Int) (bool, error)            { return false, nil }
func (c *crlProdCA) CACertificate() (*x509.Certificate, error)   { return c.rootCert, nil }

func crlTestCert(t *testing.T, cn string, serial int64, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, isCA bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert, key
}

// TestCAHandlers_VerifyCertificate_PublishedCRLThroughAdapter: the daemon
// REST verifier wraps the CA in CAAuthorityAdapter; the shared verifier must
// still see the issuing CA's published CRL through it (docs/SPEC.md parity
// with gRPC), both when it lists the certificate and when it is stale.
func TestCAHandlers_VerifyCertificate_PublishedCRLThroughAdapter(t *testing.T) {
	root, rootKey := crlTestCert(t, "CRL Adapter Root", 1, nil, nil, true)
	leaf, _ := crlTestCert(t, "leaf.example.com", 42, root, rootKey, false)
	crlWith := func(thisUpdate, nextUpdate time.Time, revoked ...*big.Int) []byte {
		t.Helper()
		var entries []x509.RevocationListEntry
		for _, s := range revoked {
			entries = append(entries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: thisUpdate})
		}
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: thisUpdate, NextUpdate: nextUpdate,
			RevokedCertificateEntries: entries,
		}, root, rootKey)
		if err != nil {
			t.Fatalf("CreateRevocationList: %v", err)
		}
		return der
	}
	now := time.Now()
	verify := func(crl []byte) CAVerifyCertificateResponse {
		t.Helper()
		prod := &crlProdCA{fakeProdCA: &fakeProdCA{initialized: true, rootCert: root}, crl: crl}
		h := NewCAHandlers(NewCAAuthorityAdapter(prod), nil, nil)
		body, _ := json.Marshal(CertificateVerifyRequest{CertificateDER: leaf.Raw, VerifyRevocation: true})
		rec := httptest.NewRecorder()
		h.handleVerifyCertificate(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ca/verify", bytes.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var resp CAVerifyCertificateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return resp
	}

	if resp := verify(crlWith(now.Add(-time.Hour), now.Add(time.Hour), leaf.SerialNumber)); resp.Valid || !resp.Revoked {
		t.Errorf("CRL lists the leaf: Valid=%v Revoked=%v errors=%v, want revoked", resp.Valid, resp.Revoked, resp.Errors)
	}
	if resp := verify(crlWith(now.Add(-2*time.Hour), now.Add(-time.Hour))); resp.Valid {
		t.Errorf("stale CRL: Valid=%v errors=%v, want undetermined (not valid)", resp.Valid, resp.Errors)
	}
	if resp := verify(crlWith(now.Add(-time.Hour), now.Add(time.Hour))); !resp.Valid || resp.Revoked {
		t.Errorf("fresh CRL without the leaf: Valid=%v Revoked=%v errors=%v, want valid", resp.Valid, resp.Revoked, resp.Errors)
	}
}
