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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/big"
	"strings"
	"testing"
	"time"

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
