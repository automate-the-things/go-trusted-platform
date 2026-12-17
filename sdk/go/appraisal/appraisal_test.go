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

package appraisal_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	xkms "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/appraisal"
)

var fixedNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func clock() time.Time { return fixedNow }

// selfSigned returns a PEM self-signed certificate and its parsed form.
func selfSigned(t *testing.T, cn string) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             fixedNow.Add(-time.Hour),
		NotAfter:              fixedNow.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert
}

// appraiseBoth appraises the evidence through the SDK and through go-xkms
// directly, asserts both answer identically, and returns the SDK verdict.
func appraiseBoth(t *testing.T, ev appraisal.Evidence, pol appraisal.Policy) appraisal.Verdict {
	t.Helper()
	ctx := context.Background()
	got, gotErr := appraisal.NewVerifier(appraisal.WithClock(clock)).Verify(ctx, ev, pol)
	want, wantErr := xkms.NewPeerAttestationVerifier(xkms.WithPeerVerifierClock(clock)).Verify(ctx, ev, pol)
	require.Equal(t, wantErr, gotErr)
	require.Equal(t, want, got, "SDK verdict differs from go-xkms")
	return got
}

// TestAppraiseAbsenceMatchesXKMS: evidence with nothing in it is denied as an
// absence through the SDK, exactly as go-xkms denies it.
func TestAppraiseAbsenceMatchesXKMS(t *testing.T) {
	v := appraiseBoth(t, appraisal.Evidence{}, appraisal.Policy{})
	require.False(t, v.Passed)
	require.Equal(t, appraisal.FailureAbsence, v.Failure)
	require.Equal(t, "absence", v.Failure.String())
	require.False(t, v.Checks.AKCertificate)
	require.False(t, v.Checks.Baseline)
	require.NotEmpty(t, v.Reason)
	require.Nil(t, v.PCRs)
}

// TestAppraiseCryptographicMatchesXKMS: an attestation key certificate that
// does not chain to the anchors is a cryptographic failure through the SDK,
// with the same per-check outcome as go-xkms.
func TestAppraiseCryptographicMatchesXKMS(t *testing.T) {
	akPEM, _ := selfSigned(t, "untrusted ak")
	_, anchor := selfSigned(t, "anchor")
	anchors := x509.NewCertPool()
	anchors.AddCert(anchor)

	ev := appraisal.Evidence{
		Quote:            []byte("not a quote"),
		Signature:        []byte("not a signature"),
		Nonce:            []byte("nonce"),
		PCRs:             map[int][]byte{0: make([]byte, 32)},
		AKCertificatePEM: akPEM,
	}
	pol := appraisal.Policy{
		Anchors:  anchors,
		Baseline: map[int][]byte{0: make([]byte, 32)},
	}
	v := appraiseBoth(t, ev, pol)
	require.False(t, v.Passed)
	require.Equal(t, appraisal.FailureCryptographic, v.Failure)
	require.False(t, v.Checks.AKCertificate)
	require.Nil(t, v.PCRs)
}

// TestAppraisePolicyErrorThroughSDK: an unusable policy is refused with the
// go-xkms *PolicyError, reachable through the SDK's PolicyError name, and no
// verdict passes.
func TestAppraisePolicyErrorThroughSDK(t *testing.T) {
	pol := appraisal.Policy{MaxEvidenceAge: -time.Second}
	v, err := appraisal.NewVerifier(appraisal.WithClock(clock)).Verify(context.Background(), appraisal.Evidence{}, pol)
	require.Error(t, err)
	var pe *appraisal.PolicyError
	require.True(t, errors.As(err, &pe), "want *appraisal.PolicyError, got %T", err)
	require.False(t, v.Passed)

	_, direct := xkms.NewPeerAttestationVerifier(xkms.WithPeerVerifierClock(clock)).Verify(context.Background(), appraisal.Evidence{}, pol)
	require.Equal(t, direct, err)
}

// TestAppraiseContextErrorThroughSDK: a done context is refused with the
// go-xkms *ContextError through the SDK, never a passing verdict.
func TestAppraiseContextErrorThroughSDK(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	v, err := appraisal.NewVerifier(appraisal.WithClock(clock)).Verify(ctx, appraisal.Evidence{}, appraisal.Policy{})
	require.Error(t, err)
	var ce *appraisal.ContextError
	require.True(t, errors.As(err, &ce), "want *appraisal.ContextError, got %T", err)
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, v.Passed)
}

// TestFailureClassTextThroughSDK: the class of a result round-trips as text
// through the SDK names, and an unknown class name is refused.
func TestFailureClassTextThroughSDK(t *testing.T) {
	for _, c := range []appraisal.FailureClass{appraisal.FailureNone, appraisal.FailureAbsence, appraisal.FailureCryptographic} {
		text, err := c.MarshalText()
		require.NoError(t, err)
		var back appraisal.FailureClass
		require.NoError(t, back.UnmarshalText(text))
		require.Equal(t, c, back)
		require.Equal(t, xkms.PeerFailureClass(c).String(), c.String())
	}
	var c appraisal.FailureClass
	require.Error(t, c.UnmarshalText([]byte("no-such-class")))
}

// TestQualifyingDataMatchesXKMS: the SDK derives the same qualifying data a
// bound quote must carry as go-xkms does.
func TestQualifyingDataMatchesXKMS(t *testing.T) {
	nonce, binding := []byte("nonce"), []byte("binding")
	require.Equal(t, xkms.PeerQualifyingData(nonce, binding), appraisal.QualifyingData(nonce, binding))
	require.NotEqual(t, appraisal.QualifyingData(nonce, nil), appraisal.QualifyingData(nonce, binding))
}

// TestNoWritableExportedVars: the SDK exports no package-level variable, so
// no importing package can replace the verifier factory, the clock option or
// the binding helpers for every caller in the process (#3181).
func TestNoWritableExportedVars(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	require.NoError(t, err)
	require.Contains(t, pkgs, "appraisal")
	for name, file := range pkgs["appraisal"].Files {
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				for _, id := range spec.(*ast.ValueSpec).Names {
					require.False(t, id.IsExported(), "%s exports writable variable %s", name, id.Name)
				}
			}
		}
	}
}

// TestChannelBindingMatchesXKMS: the forwarding ChannelBinding refuses a
// connection without a usable exporter exactly as go-xkms does.
func TestChannelBindingMatchesXKMS(t *testing.T) {
	got, gotErr := appraisal.ChannelBinding(nil)
	want, wantErr := xkms.PeerChannelBinding(nil)
	require.Equal(t, want, got)
	require.Equal(t, wantErr, gotErr)
	require.Error(t, gotErr)
	var cbe *appraisal.ChannelBindingError
	require.True(t, errors.As(gotErr, &cbe), "want *appraisal.ChannelBindingError, got %T", gotErr)
}

// handshake completes a TLS 1.3 handshake over an in-memory pipe and returns
// the client's and the server's connection state.
func handshake(t *testing.T) (client, server tls.ConnectionState) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "appraisal-tls"},
		DNSNames:     []string{"appraisal-tls"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	cConn, sConn := net.Pipe()
	t.Cleanup(func() { _ = cConn.Close(); _ = sConn.Close() })
	srv := tls.Server(sConn, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
	})
	cli := tls.Client(cConn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: "appraisal-tls",
		RootCAs:    roots,
	})
	errc := make(chan error, 1)
	go func() { errc <- srv.HandshakeContext(context.Background()) }()
	require.NoError(t, cli.HandshakeContext(context.Background()))
	require.NoError(t, <-errc)
	return cli.ConnectionState(), srv.ConnectionState()
}

// TestChannelBindingOfHandshakeMatchesXKMS proves ChannelBinding accepts the
// state of a completed TLS handshake and returns the same nonempty binding as
// go-xkms for it, and that both ends of the connection derive the same value.
func TestChannelBindingOfHandshakeMatchesXKMS(t *testing.T) {
	client, server := handshake(t)

	got, err := appraisal.ChannelBinding(&client)
	require.NoError(t, err)
	require.NotEmpty(t, got)
	want, err := xkms.PeerChannelBinding(&client)
	require.NoError(t, err)
	require.Equal(t, want, got)

	peer, err := appraisal.ChannelBinding(&server)
	require.NoError(t, err)
	require.Equal(t, got, peer, "client and server must derive the same binding")
}

// oidVerifiedTPMRestricted is tcg-cap-verifiedTPMRestricted, which go-xkms
// requires of an attestation key certificate.
var oidVerifiedTPMRestricted = func() x509.OID {
	oid, err := x509.OIDFromInts([]uint64{2, 23, 133, 11, 1, 3})
	if err != nil {
		panic(err)
	}
	return oid
}()

// validQuote is evidence a TPM would produce for the challenge, with the
// policy it satisfies: an attestation key certified Restricted by the anchor,
// a TPM2_Quote over PCR 0 bound to the channel, and the matching baseline.
func validQuote(t *testing.T) (appraisal.Evidence, appraisal.Policy) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "attestation ca"},
		NotBefore:             fixedNow.Add(-time.Hour),
		NotAfter:              fixedNow.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	akKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	akTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ak"},
		NotBefore:    fixedNow.Add(-time.Hour),
		NotAfter:     fixedNow.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		Policies:     []x509.OID{oidVerifiedTPMRestricted},
	}
	akDER, err := x509.CreateCertificate(rand.Reader, akTmpl, ca, &akKey.PublicKey, caKey)
	require.NoError(t, err)

	nonce := []byte("verifier nonce")
	binding := make([]byte, 32)
	_, err = rand.Read(binding)
	require.NoError(t, err)
	pcr0 := sha256.Sum256([]byte("firmware"))
	pcrDigest := sha256.Sum256(pcr0[:])

	attest := tpm2.TPMSAttest{
		Magic:           tpm2.TPMGeneratedValue,
		Type:            tpm2.TPMSTAttestQuote,
		ExtraData:       tpm2.TPM2BData{Buffer: appraisal.QualifyingData(nonce, binding)},
		ClockInfo:       tpm2.TPMSClockInfo{Clock: 42000, ResetCount: 3, RestartCount: 1, Safe: true},
		FirmwareVersion: 0x00070002,
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
				{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01, 0x00, 0x00}},
			}},
			PCRDigest: tpm2.TPM2BDigest{Buffer: pcrDigest[:]},
		}),
	}
	quote := tpm2.Marshal(attest)
	digest := sha256.Sum256(quote)
	sig, err := ecdsa.SignASN1(rand.Reader, akKey, digest[:])
	require.NoError(t, err)

	anchors := x509.NewCertPool()
	anchors.AddCert(ca)
	ev := appraisal.Evidence{
		Quote:            quote,
		Signature:        sig,
		Nonce:            nonce,
		PCRs:             map[int][]byte{0: pcr0[:]},
		AKCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: akDER}),
		CollectedAt:      fixedNow.Add(-time.Minute),
	}
	pol := appraisal.Policy{
		Anchors:        anchors,
		Baseline:       map[int][]byte{0: pcr0[:]},
		RequiredPCRs:   []int{0},
		MaxEvidenceAge: 5 * time.Minute,
		ChannelBinding: binding,
	}
	return ev, pol
}

// TestAppraisePassMatchesXKMS: valid evidence passes through the SDK with the
// same full verdict as go-xkms: every check held, FailureNone, and the proven
// PCRs, clock and firmware version reported (#3181).
func TestAppraisePassMatchesXKMS(t *testing.T) {
	ev, pol := validQuote(t)
	v := appraiseBoth(t, ev, pol)
	require.True(t, v.Passed, "reason: %s", v.Reason)
	require.Equal(t, appraisal.FailureNone, v.Failure)
	require.Empty(t, v.Reason)
	require.Equal(t, appraisal.Checks{
		AKCertificate:  true,
		Signature:      true,
		Nonce:          true,
		ChannelBinding: true,
		PCRDigest:      true,
		RequiredPCRs:   true,
		Baseline:       true,
		Freshness:      true,
	}, v.Checks)
	require.Equal(t, ev.PCRs, v.PCRs)
	require.Equal(t, appraisal.ClockInfo{Clock: 42000, ResetCount: 3, RestartCount: 1, Safe: true}, v.Clock)
	require.Equal(t, uint64(0x00070002), v.FirmwareVersion)
	require.Equal(t, fixedNow, v.VerifiedAt)
	require.Equal(t, time.Minute, v.EvidenceAge)
}

// TestAppraiseBaselineMismatchKeepsProvenPCRs: the same valid quote under a
// different baseline is denied as a cryptographic failure through the SDK,
// as go-xkms denies it, and still reports the proven PCR values.
func TestAppraiseBaselineMismatchKeepsProvenPCRs(t *testing.T) {
	ev, pol := validQuote(t)
	pol.Baseline = map[int][]byte{0: make([]byte, 32)}
	v := appraiseBoth(t, ev, pol)
	require.False(t, v.Passed)
	require.Equal(t, appraisal.FailureCryptographic, v.Failure)
	require.True(t, v.Checks.PCRDigest)
	require.False(t, v.Checks.Baseline)
	require.Equal(t, ev.PCRs, v.PCRs)
}
