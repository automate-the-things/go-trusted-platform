package caverify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
)

// tcgEKCertificate is the TCG EK certificate key purpose (2.23.133.8.1).
var tcgEKCertificate = asn1.ObjectIdentifier{2, 23, 133, 8, 1}

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serialCounter int64 = 1000

func issue(t *testing.T, cn string, parent *testCert, isCA bool, eku []x509.ExtKeyUsage, unknown []asn1.ObjectIdentifier) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serialCounter++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serialCounter),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		ExtKeyUsage:           eku,
		UnknownExtKeyUsage:    unknown,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("CreateCertificate %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate %s: %v", cn, err)
	}
	return &testCert{cert: cert, key: key}
}

// fakeCA is a platform CA whose issuing certificate is issuing and whose
// in-memory IsRevoked answers from revoked.
type fakeCA struct {
	root, inter, issuing *x509.Certificate
	revoked              map[string]bool
}

func (f *fakeCA) TrustedRoot() (*x509.Certificate, error) { return f.root, nil }
func (f *fakeCA) TrustedIntermediate() (*x509.Certificate, error) {
	if f.inter == nil {
		return nil, errors.New("no intermediate")
	}
	return f.inter, nil
}
func (f *fakeCA) CACertificate() (*x509.Certificate, error) { return f.issuing, nil }
func (f *fakeCA) IsRevoked(serial *big.Int) (bool, error) {
	return f.revoked[serial.String()], nil
}

type fakeStore map[string]bool

func (s fakeStore) Exists(_ context.Context, key string) (bool, error) { return s[key], nil }

func storesOf(byCN map[string]fakeStore) StoreFor {
	return func(cn string) RecordStore {
		if s, ok := byCN[cn]; ok {
			return s
		}
		return fakeStore{}
	}
}

func TestVerify_RevokedIntermediateRevokesLeaf(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	inter := issue(t, "Platform Intermediate", root, true, nil, nil)
	leaf := issue(t, "leaf.example.com", inter, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	ca := &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert}

	req := Request{Cert: leaf.cert, VerifyRevocation: true}

	clean := Verify(context.Background(), ca, PlatformResolver(ca, storesOf(nil)), req)
	if !clean.Valid || clean.Revoked {
		t.Fatalf("no revocation: Valid=%v Revoked=%v errors=%v, want valid", clean.Valid, clean.Revoked, clean.Errors)
	}

	// Only the intermediate is revoked, recorded in the root's store; the
	// leaf itself is in good standing with the intermediate.
	stores := storesOf(map[string]fakeStore{
		"Platform Root": {revocationRecordKey(inter.cert.SerialNumber): true},
	})
	res := Verify(context.Background(), ca, PlatformResolver(ca, stores), req)
	if res.Valid || !res.Revoked {
		t.Fatalf("revoked intermediate: Valid=%v Revoked=%v errors=%v, want revoked", res.Valid, res.Revoked, res.Errors)
	}
}

// An expired platform-issued certificate keeps its recorded revocation:
// the verdict stays invalid and reports Revoked, as the daemon gRPC and
// REST handlers did before chain validation gated the lookup.
func TestVerify_ExpiredRevokedLeafStaysRevoked(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	inter := issue(t, "Platform Intermediate", root, true, nil, nil)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serialCounter++
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(serialCounter),
		Subject:               pkix.Name{CommonName: "expired.example.com"},
		NotBefore:             time.Now().Add(-50 * time.Minute),
		NotAfter:              time.Now().Add(-10 * time.Minute),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, inter.cert, &key.PublicKey, inter.key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	ca := &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert}
	req := Request{Cert: leaf, VerifyExpiration: true, VerifyRevocation: true}

	clean := Verify(context.Background(), ca, PlatformResolver(ca, storesOf(nil)), req)
	if clean.Valid || clean.Revoked {
		t.Fatalf("expired, not revoked: Valid=%v Revoked=%v errors=%v, want invalid, not revoked", clean.Valid, clean.Revoked, clean.Errors)
	}

	stores := storesOf(map[string]fakeStore{
		"Platform Intermediate": {revocationRecordKey(leaf.SerialNumber): true},
	})
	res := Verify(context.Background(), ca, PlatformResolver(ca, stores), req)
	if res.Valid || !res.Revoked || !slices.Contains(res.Errors, "certificate has been revoked") {
		t.Fatalf("expired and revoked: Valid=%v Revoked=%v errors=%v, want invalid and revoked", res.Valid, res.Revoked, res.Errors)
	}
}

func TestVerify_ExternalRootRevocationIsUndetermined(t *testing.T) {
	platformRoot := issue(t, "Platform Root", nil, true, nil, nil)
	extRoot := issue(t, "External Root", nil, true, nil, nil)
	leaf := issue(t, "ext.example.com", extRoot, false, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil)
	ca := &fakeCA{root: platformRoot.cert, issuing: platformRoot.cert}
	// A store that would answer "not revoked" for anything must not be
	// taken as the external issuer's answer.
	stores := storesOf(map[string]fakeStore{"External Root": {}})

	res := Verify(context.Background(), ca, PlatformResolver(ca, stores), Request{
		Cert: leaf.cert, TrustedRoots: []*x509.Certificate{extRoot.cert}, VerifyRevocation: true,
	})
	if res.Valid || res.Revoked {
		t.Fatalf("Valid=%v Revoked=%v errors=%v, want undetermined", res.Valid, res.Revoked, res.Errors)
	}
	if !slices.Contains(res.Errors, ErrRevocationUndetermined.Error()) || res.RevocationErr == nil {
		t.Fatalf("errors=%v RevocationErr=%v, want %q", res.Errors, res.RevocationErr, ErrRevocationUndetermined)
	}

	noRev := Verify(context.Background(), ca, PlatformResolver(ca, stores), Request{
		Cert: leaf.cert, TrustedRoots: []*x509.Certificate{extRoot.cert},
	})
	if !noRev.Valid {
		t.Fatalf("without revocation check: errors=%v, want valid", noRev.Errors)
	}
}

func TestChains_TCGUsage(t *testing.T) {
	root := issue(t, "TPM Root", nil, true, nil, nil)

	t.Run("TCG-only leaf under an unrestricted issuer is valid", func(t *testing.T) {
		ek := issue(t, "EK", root, false, nil, []asn1.ObjectIdentifier{tcgEKCertificate})
		chains, err := Chains(&fakeCA{root: root.cert}, nil, ek.cert)
		if err != nil || len(chains) == 0 {
			t.Fatalf("Chains: %v (chains %d), want a chain", err, len(chains))
		}
	})

	t.Run("TCG-only leaf under an issuer allowing the TCG purpose is valid", func(t *testing.T) {
		inter := issue(t, "TPM Mfg CA", root, true, nil, []asn1.ObjectIdentifier{tcgEKCertificate})
		ek := issue(t, "EK", inter, false, nil, []asn1.ObjectIdentifier{tcgEKCertificate})
		if _, err := Chains(&fakeCA{root: root.cert, inter: inter.cert}, nil, ek.cert); err != nil {
			t.Fatalf("Chains: %v, want a chain", err)
		}
	})

	t.Run("TCG-only leaf under a server-auth-only issuer is incompatible", func(t *testing.T) {
		inter := issue(t, "Web CA", root, true, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
		ek := issue(t, "EK", inter, false, nil, []asn1.ObjectIdentifier{tcgEKCertificate})
		_, err := Chains(&fakeCA{root: root.cert, inter: inter.cert}, nil, ek.cert)
		var invalid x509.CertificateInvalidError
		if !errors.As(err, &invalid) || invalid.Reason != x509.IncompatibleUsage {
			t.Fatalf("Chains error = %v, want IncompatibleUsage", err)
		}
	})
}

func TestParseTrustedRoots(t *testing.T) {
	a := issue(t, "Root A", nil, true, nil, nil)
	b := issue(t, "Root B", nil, true, nil, nil)
	pemAB := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.cert.Raw})...)

	got, err := ParseTrustedRoots([][]byte{a.cert.Raw, pemAB})
	if err != nil {
		t.Fatalf("ParseTrustedRoots: %v", err)
	}
	if len(got) != 3 || !got[0].Equal(a.cert) || !got[1].Equal(a.cert) || !got[2].Equal(b.cert) {
		t.Fatalf("got %d roots, want DER A then PEM A, B", len(got))
	}

	for name, bad := range map[string][]byte{
		"garbage":       []byte("not a certificate"),
		"truncated DER": a.cert.Raw[:len(a.cert.Raw)/2],
		"bad PEM body":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
		// pem.Decode skips forward to the next decodable block; neither
		// the broken block nor the stray text may vanish from the bundle.
		"malformed block then valid": append([]byte("-----BEGIN CERTIFICATE-----\n!!not base64!!\n-----END CERTIFICATE-----\n"),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.cert.Raw})...),
		"stray text between blocks": append(append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw}),
			[]byte("stray text\n")...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.cert.Raw})...),
	} {
		if _, err := ParseTrustedRoots([][]byte{bad}); err == nil {
			t.Errorf("%s: no error, want a malformed-root error", name)
		}
	}
}

// A caller-supplied end-entity certificate is no anchor: as its own
// one-certificate chain it would skip every revocation lookup. The
// platform's own root, verified as itself, stays a clean one-link chain.
func TestParseTrustedRoots_RejectsEndEntity(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	leaf := issue(t, "revoked.example.com", root, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)

	for name, entry := range map[string][]byte{
		"DER": leaf.cert.Raw,
		"PEM": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw}),
	} {
		if _, err := ParseTrustedRoots([][]byte{entry}); err == nil {
			t.Errorf("%s end-entity root: no error, want a not-a-CA error", name)
		}
	}

	ca := &fakeCA{root: root.cert, issuing: root.cert}
	res := Verify(context.Background(), ca, PlatformResolver(ca, storesOf(nil)),
		Request{Cert: root.cert, VerifyRevocation: true})
	if !res.Valid || res.Revoked {
		t.Fatalf("platform root: Valid=%v Revoked=%v errors=%v, want valid", res.Valid, res.Revoked, res.Errors)
	}
}

func TestStoresFrom_NoStoreIsUndetermined(t *testing.T) {
	if got := StoresFrom(nil); got != nil {
		t.Fatalf("StoresFrom(nil) = non-nil, want nil")
	}

	root := issue(t, "Platform Root", nil, true, nil, nil)
	leaf := issue(t, "leaf.example.com", root, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	ca := &fakeCA{root: root.cert, issuing: root.cert}
	req := Request{Cert: leaf.cert, VerifyRevocation: true}

	factories := map[string]quicbaasca.ObjectStoreFactoryFunc{
		"factory error": func(string) (xkmssdk.ObjectStorage, error) {
			return nil, errors.New("object storage unavailable")
		},
		"no store": func(string) (xkmssdk.ObjectStorage, error) { return nil, nil },
	}
	for name, factory := range factories {
		t.Run(name, func(t *testing.T) {
			stores := StoresFrom(factory)
			if stores == nil {
				t.Fatalf("StoresFrom(factory) = nil, want a locator")
			}
			if got := stores("Platform Root"); got != nil {
				t.Fatalf("stores(cn) = %v, want nil", got)
			}
			res := Verify(context.Background(), ca, PlatformResolver(ca, stores), req)
			if res.Valid || res.Revoked {
				t.Fatalf("Valid=%v Revoked=%v errors=%v, want undetermined, never \"not revoked\"", res.Valid, res.Revoked, res.Errors)
			}
			if !slices.Contains(res.Errors, ErrRevocationUndetermined.Error()) || res.RevocationErr == nil {
				t.Fatalf("errors=%v RevocationErr=%v, want %q", res.Errors, res.RevocationErr, ErrRevocationUndetermined)
			}
		})
	}
}

// crlCA is a fakeCA that also publishes a CRL.
type crlCA struct {
	*fakeCA
	der []byte
}

func (c *crlCA) CRL(context.Context) ([]byte, error) { return c.der, nil }

func TestIssuingCASource_StaleCRLIsUndetermined(t *testing.T) {
	root := issue(t, "CRL Root", nil, true, nil, nil)
	leaf := issue(t, "crl.example.com", root, false, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil)
	crlWith := func(thisUpdate, nextUpdate time.Time) []byte {
		t.Helper()
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: thisUpdate, NextUpdate: nextUpdate,
		}, root.cert, root.key)
		if err != nil {
			t.Fatalf("CreateRevocationList: %v", err)
		}
		return der
	}
	base := &fakeCA{root: root.cert, issuing: root.cert}
	now := time.Now()

	fresh := &crlCA{fakeCA: base, der: crlWith(now.Add(-time.Hour), now.Add(time.Hour))}
	if revoked, err := issuingCASource(fresh, nil, root.cert)(context.Background(), leaf.cert); err != nil || revoked {
		t.Fatalf("fresh CRL: revoked=%v err=%v, want not revoked", revoked, err)
	}

	stale := &crlCA{fakeCA: base, der: crlWith(now.Add(-2*time.Hour), now.Add(-time.Hour))}
	revoked, err := issuingCASource(stale, nil, root.cert)(context.Background(), leaf.cert)
	if err == nil || revoked {
		t.Fatalf("stale CRL: revoked=%v err=%v, want undetermined (an error)", revoked, err)
	}

	// Absence from a CRL with no freshness bound, or one not yet in
	// force, is no evidence of good standing.
	for name, der := range map[string][]byte{
		"no NextUpdate":     crlWithoutNextUpdate(t, root, now.Add(-time.Hour)),
		"future ThisUpdate": crlWith(now.Add(time.Hour), now.Add(2*time.Hour)),
	} {
		unbound := &crlCA{fakeCA: base, der: der}
		revoked, err := issuingCASource(unbound, nil, root.cert)(context.Background(), leaf.cert)
		if err == nil || revoked {
			t.Errorf("%s: revoked=%v err=%v, want undetermined (an error)", name, revoked, err)
		}
	}
}

// A serial revoked before a reload reads as not revoked in memory; with no
// store record and no published CRL that negative is no answer at all.
func TestIssuingCASource_InMemoryOnlyIsUndetermined(t *testing.T) {
	root := issue(t, "Reload Root", nil, true, nil, nil)
	leaf := issue(t, "reload.example.com", root, false, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil)
	// The in-memory map forgot the revocation at the reload.
	ca := &fakeCA{root: root.cert, issuing: root.cert, revoked: map[string]bool{}}

	revoked, err := issuingCASource(ca, nil, root.cert)(context.Background(), leaf.cert)
	if err == nil || revoked {
		t.Fatalf("in-memory only: revoked=%v err=%v, want undetermined (an error)", revoked, err)
	}
}

// The durable twins of the in-memory case: the store record or the
// published CRL decides, whatever the in-memory map says.
func TestIssuingCASource_DurableSourceDecides(t *testing.T) {
	root := issue(t, "Durable Root", nil, true, nil, nil)
	leaf := issue(t, "durable.example.com", root, false, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil)
	ca := &fakeCA{root: root.cert, issuing: root.cert, revoked: map[string]bool{}}
	ctx := context.Background()
	now := time.Now()
	crlListing := func(serials ...*big.Int) []byte {
		t.Helper()
		var entries []x509.RevocationListEntry
		for _, s := range serials {
			entries = append(entries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: now.Add(-time.Minute)})
		}
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour),
			RevokedCertificateEntries: entries,
		}, root.cert, root.key)
		if err != nil {
			t.Fatalf("CreateRevocationList: %v", err)
		}
		return der
	}

	withRecord := storesOf(map[string]fakeStore{"Durable Root": {revocationRecordKey(leaf.cert.SerialNumber): true}})
	if revoked, err := issuingCASource(ca, withRecord, root.cert)(ctx, leaf.cert); err != nil || !revoked {
		t.Errorf("store record: revoked=%v err=%v, want revoked", revoked, err)
	}
	noRecord := storesOf(map[string]fakeStore{"Durable Root": {}})
	if revoked, err := issuingCASource(ca, noRecord, root.cert)(ctx, leaf.cert); err != nil || revoked {
		t.Errorf("no store record: revoked=%v err=%v, want not revoked", revoked, err)
	}

	listed := &crlCA{fakeCA: ca, der: crlListing(leaf.cert.SerialNumber)}
	if revoked, err := issuingCASource(listed, nil, root.cert)(ctx, leaf.cert); err != nil || !revoked {
		t.Errorf("CRL lists serial: revoked=%v err=%v, want revoked", revoked, err)
	}
	unlisted := &crlCA{fakeCA: ca, der: crlListing(big.NewInt(1))}
	if revoked, err := issuingCASource(unlisted, nil, root.cert)(ctx, leaf.cert); err != nil || revoked {
		t.Errorf("CRL without serial: revoked=%v err=%v, want not revoked", revoked, err)
	}
}

// crlWithoutNextUpdate signs an empty v2 CRL that omits the optional
// nextUpdate field (RFC 5280 5.1.2.5), which x509.CreateRevocationList
// cannot produce.
func crlWithoutNextUpdate(t *testing.T, issuer *testCert, thisUpdate time.Time) []byte {
	t.Helper()
	alg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}
	tbs, err := asn1.Marshal(struct {
		Version    int
		Signature  pkix.AlgorithmIdentifier
		Issuer     asn1.RawValue
		ThisUpdate time.Time `asn1:"utc"`
	}{1, alg, asn1.RawValue{FullBytes: issuer.cert.RawSubject}, thisUpdate.UTC()})
	if err != nil {
		t.Fatalf("marshal tbs: %v", err)
	}
	digest := sha256.Sum256(tbs)
	sig, err := ecdsa.SignASN1(rand.Reader, issuer.key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	der, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, alg, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
	if err != nil {
		t.Fatalf("marshal crl: %v", err)
	}
	if crl, err := x509.ParseRevocationList(der); err != nil || !crl.NextUpdate.IsZero() {
		t.Fatalf("ParseRevocationList: %v (want a CRL without NextUpdate)", err)
	}
	return der
}

// A subordinate CA the platform issued, supplied as its own anchor, verifies
// as a one-certificate chain; its platform issuer's recorded revocation must
// still be looked up and reported.
func TestVerify_SelfAnchoredSubordinateCAKeepsRevocation(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	sub := issue(t, "Subordinate CA", root, true, nil, nil)
	ca := &fakeCA{root: root.cert, issuing: root.cert}
	req := Request{Cert: sub.cert, TrustedRoots: []*x509.Certificate{sub.cert}, VerifyRevocation: true}

	clean := Verify(context.Background(), ca, PlatformResolver(ca, storesOf(nil)), req)
	if !clean.Valid || clean.Revoked {
		t.Fatalf("not revoked: Valid=%v Revoked=%v errors=%v, want valid", clean.Valid, clean.Revoked, clean.Errors)
	}

	stores := storesOf(map[string]fakeStore{
		"Platform Root": {revocationRecordKey(sub.cert.SerialNumber): true},
	})
	res := Verify(context.Background(), ca, PlatformResolver(ca, stores), req)
	if res.Valid || !res.Revoked {
		t.Fatalf("recorded revocation: Valid=%v Revoked=%v errors=%v, want revoked", res.Valid, res.Revoked, res.Errors)
	}

	byLookup := &fakeCA{root: root.cert, issuing: root.cert, revoked: map[string]bool{sub.cert.SerialNumber.String(): true}}
	res = Verify(context.Background(), byLookup, PlatformResolver(byLookup, storesOf(nil)), req)
	if res.Valid || !res.Revoked {
		t.Fatalf("in-memory revocation: Valid=%v Revoked=%v errors=%v, want revoked", res.Valid, res.Revoked, res.Errors)
	}
}

// TestVerify_SuppliedIntermediateKeepsItsRevocation covers a caller that
// supplies the platform intermediate as a trust anchor: the leaf then
// verifies on a chain ending at the intermediate, but the root's record
// revoking the intermediate still applies.
func TestVerify_SuppliedIntermediateKeepsItsRevocation(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	inter := issue(t, "Platform Intermediate", root, true, nil, nil)
	leaf := issue(t, "leaf.example.com", inter, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	ca := &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert}
	req := Request{Cert: leaf.cert, TrustedRoots: []*x509.Certificate{inter.cert}, VerifyRevocation: true}

	clean := Verify(context.Background(), ca, PlatformResolver(ca, storesOf(nil)), req)
	if !clean.Valid || clean.Revoked {
		t.Fatalf("no revocation: Valid=%v Revoked=%v errors=%v, want valid", clean.Valid, clean.Revoked, clean.Errors)
	}

	stores := storesOf(map[string]fakeStore{
		"Platform Root": {revocationRecordKey(inter.cert.SerialNumber): true},
	})
	res := Verify(context.Background(), ca, PlatformResolver(ca, stores), req)
	if res.Valid || !res.Revoked {
		t.Fatalf("revoked supplied intermediate: Valid=%v Revoked=%v errors=%v, want revoked", res.Valid, res.Revoked, res.Errors)
	}
}

// TestChainsRevocation_FailedLookupKeepsLaterRevocation covers a chain whose
// leaf lookup fails (for example a stale issuing CRL) while the root's
// record revokes the intermediate: the definitive revocation wins.
func TestChainsRevocation_FailedLookupKeepsLaterRevocation(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	inter := issue(t, "Platform Intermediate", root, true, nil, nil)
	leaf := issue(t, "leaf.example.com", inter, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	chain := []*x509.Certificate{leaf.cert, inter.cert, root.cert}
	interRevoked := false
	resolve := func(issuer *x509.Certificate) Source {
		if issuer.Equal(inter.cert) {
			return func(context.Context, *x509.Certificate) (bool, error) {
				return false, errors.New("issuing CRL is stale")
			}
		}
		return func(_ context.Context, c *x509.Certificate) (bool, error) {
			return interRevoked && c.Equal(inter.cert), nil
		}
	}

	revoked, _, err := chainsRevocation(context.Background(), [][]*x509.Certificate{chain}, resolve)
	if revoked || !errors.Is(err, ErrRevocationUndetermined) {
		t.Fatalf("leaf lookup failed, nothing recorded: revoked=%v err=%v, want undetermined", revoked, err)
	}

	interRevoked = true
	revoked, _, err = chainsRevocation(context.Background(), [][]*x509.Certificate{chain}, resolve)
	if !revoked || err != nil {
		t.Fatalf("leaf lookup failed, intermediate revoked: revoked=%v err=%v, want revoked", revoked, err)
	}
}

// TestVerify_RevokedLeafOutlivingExpiredIssuerStaysRevoked covers an expired
// leaf whose intermediate expired before the leaf did: the chain was valid
// while both were, and the recorded revocation must still be reported.
func TestVerify_RevokedLeafOutlivingExpiredIssuerStaysRevoked(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	create := func(cn string, parent *testCert, isCA bool, notBefore, notAfter time.Time) *testCert {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		serialCounter++
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serialCounter),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			BasicConstraintsValid: true,
			IsCA:                  isCA,
			KeyUsage:              x509.KeyUsageDigitalSignature,
		}
		if isCA {
			tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.cert, &key.PublicKey, parent.key)
		if err != nil {
			t.Fatalf("CreateCertificate %s: %v", cn, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate %s: %v", cn, err)
		}
		return &testCert{cert: cert, key: key}
	}
	now := time.Now()
	inter := create("Platform Intermediate", root, true, now.Add(-55*time.Minute), now.Add(-30*time.Minute))
	leaf := create("outlived.example.com", inter, false, now.Add(-50*time.Minute), now.Add(-10*time.Minute))
	ca := &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert}
	req := Request{Cert: leaf.cert, VerifyExpiration: true, VerifyRevocation: true}

	clean := Verify(context.Background(), ca, PlatformResolver(ca, storesOf(nil)), req)
	if clean.Valid || clean.Revoked {
		t.Fatalf("expired, not revoked: Valid=%v Revoked=%v errors=%v, want invalid, not revoked", clean.Valid, clean.Revoked, clean.Errors)
	}

	stores := storesOf(map[string]fakeStore{
		"Platform Intermediate": {revocationRecordKey(leaf.cert.SerialNumber): true},
	})
	res := Verify(context.Background(), ca, PlatformResolver(ca, stores), req)
	if res.Valid || !res.Revoked || !slices.Contains(res.Errors, "certificate has been revoked") {
		t.Fatalf("outlived issuer, revoked: Valid=%v Revoked=%v errors=%v, want invalid and revoked", res.Valid, res.Revoked, res.Errors)
	}
}

// issueAt issues like issue, inside the given validity window.
func issueAt(t *testing.T, cn string, parent *testCert, isCA bool, eku []x509.ExtKeyUsage, notBefore, notAfter time.Time) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serialCounter++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serialCounter),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		ExtKeyUsage:           eku,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("CreateCertificate %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate %s: %v", cn, err)
	}
	return &testCert{cert: cert, key: key}
}

// TestVerify_SuppliedIntermediateOutlivingExpiredRootKeepsItsRevocation:
// a still-current platform intermediate supplied as the anchor after its
// root expired keeps the root's record of it, and an intermediate the
// platform root cannot authenticate leaves the verdict undetermined.
func TestVerify_SuppliedIntermediateOutlivingExpiredRootKeepsItsRevocation(t *testing.T) {
	now := time.Now()
	root := issueAt(t, "Platform Root", nil, true, nil, now.Add(-2*time.Hour), now.Add(-30*time.Minute))
	inter := issueAt(t, "Platform Intermediate", root, true, nil, now.Add(-time.Hour), now.Add(time.Hour))
	leaf := issue(t, "leaf.example.com", inter, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	ca := &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert}
	req := Request{Cert: leaf.cert, TrustedRoots: []*x509.Certificate{inter.cert}, VerifyRevocation: true}

	clean := Verify(context.Background(), ca, PlatformResolver(ca, storesOf(nil)), req)
	if !clean.Valid || clean.Revoked {
		t.Fatalf("no revocation: Valid=%v Revoked=%v errors=%v, want valid", clean.Valid, clean.Revoked, clean.Errors)
	}

	stores := storesOf(map[string]fakeStore{
		"Platform Root": {revocationRecordKey(inter.cert.SerialNumber): true},
	})
	res := Verify(context.Background(), ca, PlatformResolver(ca, stores), req)
	if res.Valid || !res.Revoked {
		t.Fatalf("revoked intermediate, expired root: Valid=%v Revoked=%v errors=%v, want revoked", res.Valid, res.Revoked, res.Errors)
	}

	// A platform root of the same name but another key cannot
	// authenticate the intermediate: its record cannot be consulted.
	other := issueAt(t, "Platform Root", nil, true, nil, now.Add(-2*time.Hour), now.Add(-30*time.Minute))
	otherCA := &fakeCA{root: other.cert, issuing: other.cert}
	und := Verify(context.Background(), otherCA, PlatformResolver(otherCA, storesOf(nil)), req)
	if und.Valid || und.Revoked || !slices.Contains(und.Errors, ErrRevocationUndetermined.Error()) {
		t.Fatalf("unauthenticated platform issuer: Valid=%v Revoked=%v errors=%v, want undetermined", und.Valid, und.Revoked, und.Errors)
	}
}

// TestVerify_EndEntityAnchorIsRejected: an end-entity certificate passed
// straight to Verify or Chains as a trust anchor anchors nothing, not
// even itself.
func TestVerify_EndEntityAnchorIsRejected(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	selfSigned := issue(t, "self.example.com", nil, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	ca := &fakeCA{root: root.cert, issuing: root.cert}

	if chains, err := Chains(ca, []*x509.Certificate{selfSigned.cert}, selfSigned.cert); err == nil {
		t.Fatalf("Chains with an end-entity anchor: chains=%d, want an error", len(chains))
	}
	res := Verify(context.Background(), ca, PlatformResolver(ca, storesOf(nil)), Request{
		Cert: selfSigned.cert, TrustedRoots: []*x509.Certificate{selfSigned.cert},
	})
	if res.Valid {
		t.Fatalf("end-entity trusted as itself: Valid=%v chain=%v, want invalid", res.Valid, res.Chain)
	}
}

// TestVerify_ReportedChainIsTheVerifiedTrustPath: the platform issuers
// above a supplied anchor decide revocation, but are not reported as
// the trust path, since their usage was never checked against the leaf.
func TestVerify_ReportedChainIsTheVerifiedTrustPath(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil)
	inter := issue(t, "Platform Intermediate", root, true, nil, nil)
	leaf := issue(t, "leaf.example.com", inter, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	ca := &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert}
	req := Request{Cert: leaf.cert, TrustedRoots: []*x509.Certificate{inter.cert}, VerifyRevocation: true}

	res := Verify(context.Background(), ca, PlatformResolver(ca, storesOf(nil)), req)
	want := []string{
		hex.EncodeToString(leaf.cert.SerialNumber.Bytes()),
		hex.EncodeToString(inter.cert.SerialNumber.Bytes()),
	}
	if !res.Valid || !slices.Equal(res.Chain, want) {
		t.Fatalf("Valid=%v chain=%v errors=%v, want valid with chain %v", res.Valid, res.Chain, res.Errors, want)
	}

	stores := storesOf(map[string]fakeStore{
		"Platform Root": {revocationRecordKey(inter.cert.SerialNumber): true},
	})
	if rev := Verify(context.Background(), ca, PlatformResolver(ca, stores), req); rev.Valid || !rev.Revoked {
		t.Fatalf("root revoked the anchor: Valid=%v Revoked=%v errors=%v, want revoked", rev.Valid, rev.Revoked, rev.Errors)
	}
}
