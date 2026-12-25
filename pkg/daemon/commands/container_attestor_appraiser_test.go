// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package commands

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	qbservice "github.com/jeremyhahn/go-quicbaas/pkg/service"
	"github.com/jeremyhahn/go-quicbaas/pkg/service/attestationtest"
	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/orchestration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
)

// TestContainerAttestorDepsFrom_LogsAppraiserFailure makes the Verifier's
// record store impossible to create: the reason must reach the log, and no
// appraiser is handed on.
func TestContainerAttestorDepsFrom_LogsAppraiserFailure(t *testing.T) {
	platformDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(platformDir, "attestation"), []byte("a file, not a directory"), 0o600))
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	deps := containerAttestorDepsFrom(logger, &app.App{PlatformDir: platformDir}, &daemon.Config{}, nil, nil)

	assert.True(t, deps.Appraiser == nil, "Appraiser must be a nil interface")
	assert.Contains(t, logs.String(), "level=WARN")
	assert.Contains(t, logs.String(), "host appraiser could not be built")
	assert.Contains(t, logs.String(), "not a directory")
}

// TestNewHostAppraiser_EmptyReferenceValuesFailAppraisal appraises a genuine
// quote over the daemon's own record store. It passes only against reference
// values that cover the quoted registers: with none stored, or with a signed
// set that lists no register in the quoted bank, the host is not verified.
func TestNewHostAppraiser_EmptyReferenceValuesFailAppraisal(t *testing.T) {
	const name = "device-profile-9"
	ctx := tenantctx.WithTenant(context.Background(), "tenant-a")
	platformDir := t.TempDir()

	akCA, err := attestationtest.NewAuthority("ak root")
	require.NoError(t, err)
	ak, err := attestationtest.IssueAttestationKey(akCA, true)
	require.NoError(t, err)
	signerCA, err := attestationtest.NewAuthority("reference signer root")
	require.NoError(t, err)
	signerCert, signerKey, err := attestationtest.SignerUnder(signerCA)
	require.NoError(t, err)

	store, err := newFileAttestationStore(filepath.Join(platformDir, "attestation", "verifier"))
	require.NoError(t, err)
	verifier := qbservice.NewAttestationService(nil, nil, qbservice.WithAttestationStore(store))
	for kind, ca := range map[qbservice.EndorsementKind]*attestationtest.Authority{
		qbservice.EndorsementAKRoot:          akCA,
		qbservice.EndorsementReferenceSigner: signerCA,
	} {
		_, err = verifier.PutEndorsement(ctx, &qbservice.PutEndorsementRequest{
			Name: string(kind), Kind: kind, CertificatePEM: ca.CertificatePEM(),
		})
		require.NoError(t, err)
	}
	putReferenceValues := func(digests []attestationtest.PCRDigest) error {
		corim, err := attestationtest.SignCoRIMDigests(digests, signerKey, []*x509.Certificate{signerCert, signerCA.Certificate})
		if err != nil {
			return err
		}
		_, err = verifier.PutReferenceValues(ctx, &qbservice.PutReferenceValuesRequest{Name: name, SignedCoRIM: corim})
		return err
	}

	appraiser, err := newHostAppraiser(&app.App{PlatformDir: platformDir})
	require.NoError(t, err)
	eventLog, pcrs := attestationtest.BootEventLog([]attestationtest.LogEvent{{PCR: 0, Digest: bytes.Repeat([]byte{0x11}, 32)}})
	nonce := bytes.Repeat([]byte{0x5a}, 32)
	quote, err := attestationtest.SignQuote(ak, pcrs, nonce)
	require.NoError(t, err)
	appraise := func(referenceValues string) (*orchestration.HostAppraisal, error) {
		return appraiser.AppraiseHost(ctx, &orchestration.HostEvidence{
			ReferenceValues: referenceValues,
			AKCertificate:   ak.Certificate,
			Nonce:           nonce,
			Quoted:          quote.Attest,
			Signature:       quote.Signature,
			PCRs:            pcrs,
			EventLog:        eventLog,
			PCRBank:         "sha256",
		})
	}
	requireRefused := func(t *testing.T, referenceValues string) {
		t.Helper()
		appraisal, err := appraise(referenceValues)
		if err == nil {
			require.NotNil(t, appraisal)
			assert.False(t, appraisal.Verified, "a host with no reference values must not be verified")
			assert.NotEmpty(t, appraisal.Failures)
		}
		_, err = appraiser.ReferencePCRs(ctx, referenceValues, crypto.SHA256)
		assert.Error(t, err, "no register can be quoted for an empty set")
	}

	t.Run("no name", func(t *testing.T) { requireRefused(t, "") })
	t.Run("nothing stored", func(t *testing.T) { requireRefused(t, name) })
	t.Run("signed set empty in the quoted bank", func(t *testing.T) {
		require.NoError(t, putReferenceValues([]attestationtest.PCRDigest{
			{Index: 0, Hash: crypto.SHA384, Value: bytes.Repeat([]byte{0x22}, 48)},
		}))
		requireRefused(t, name)
	})
	t.Run("covering set verifies", func(t *testing.T) {
		require.NoError(t, putReferenceValues(attestationtest.SHA256Digests(pcrs)))
		appraisal, err := appraise(name)
		require.NoError(t, err)
		assert.True(t, appraisal.Verified, "failures: %+v", appraisal.Failures)
	})
}
