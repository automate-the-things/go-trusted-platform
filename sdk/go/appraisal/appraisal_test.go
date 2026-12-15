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
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/peer"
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
	want, wantErr := peer.NewVerifier(peer.WithClock(clock)).Verify(ctx, ev, pol)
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

	_, direct := peer.NewVerifier(peer.WithClock(clock)).Verify(context.Background(), appraisal.Evidence{}, pol)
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
		require.Equal(t, peer.FailureClass(c).String(), c.String())
	}
	var c appraisal.FailureClass
	err := c.UnmarshalText([]byte("no-such-class"))
	var fe *appraisal.FailureClassError
	require.True(t, errors.As(err, &fe), "want *appraisal.FailureClassError, got %T", err)
}

// TestQualifyingDataMatchesXKMS: the SDK derives the same qualifying data a
// bound quote must carry as go-xkms does.
func TestQualifyingDataMatchesXKMS(t *testing.T) {
	nonce, binding := []byte("nonce"), []byte("binding")
	require.Equal(t, peer.QualifyingData(nonce, binding), appraisal.QualifyingData(nonce, binding))
	require.NotEqual(t, appraisal.QualifyingData(nonce, nil), appraisal.QualifyingData(nonce, binding))
}

// TestChallengeTypeDeviceAttest01 names the ACME challenge as the draft does.
func TestChallengeTypeDeviceAttest01(t *testing.T) {
	require.Equal(t, "device-attest-01", string(appraisal.ChallengeTypeDeviceAttest01))
}
