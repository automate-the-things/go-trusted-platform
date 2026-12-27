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

//go:build integration

package tpm

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIdentityCLI drives the IDevIDService operations of row #2055 through
// the built platformctl against the suite's platformd. The file name sorts
// before multiprotocol_test.go, so it runs before TestTPMMultiProtocol's
// lifecycle clears the TPM.
//
// These subtests change no identity key and no certificate on the shared
// daemon: the reads, a CSR, the DeleteIAK refusal, and the certificate
// installs, which put back only what the daemon returned. LDevID create is
// driven only as its refusal: the suite's daemon holds no IDevID
// certificate, so CreateLDevID refuses and writes no key. IAK generate,
// which makes a new key, is not driven here. No key and no certificate on
// the shared daemon changes (docs/plans/2055.md, Risks).
func TestIdentityCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	var adapter IdentityCommands = NewCLIAdapter()
	require.NoError(t, adapter.Setup(ctx), "the CLI adapter must find platformctl and write its config")
	defer func() {
		if err := adapter.Teardown(); err != nil {
			t.Logf("Warning: teardown error for %s: %v", adapter.Name(), err)
		}
	}()

	t.Run("Status", func(t *testing.T) {
		status, err := adapter.Status(ctx)
		require.NoError(t, err)
		for _, name := range []string{"IAK", "IDevID"} {
			row, ok := status.Object(name)
			require.True(t, ok, "tpm status lists the %s row", name)
			// HasIAK and HasIDevID answered: a failed call fills Error.
			assert.Empty(t, row.Error, "tpm status %s row", name)
			if !row.HandlePresent {
				assert.NotEmpty(t, row.Note, "an absent %s row names its remedy", name)
			}
		}
	})

	t.Run("DeviceAttributes", func(t *testing.T) {
		attrs, err := adapter.DeviceAttributes(ctx)
		require.NoError(t, err)
		assert.NotEmpty(t, attrs.Manufacturer, "GetDeviceAttributes returns the TPM manufacturer")
	})

	t.Run("Flush", func(t *testing.T) {
		flush, err := adapter.Flush(ctx)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, flush.FlushedCount, int64(0))

		// The daemon answers a second flush too: nothing is left to break.
		_, err = adapter.Flush(ctx)
		require.NoError(t, err)
	})

	// The IAK subtests below change nothing on the daemon. Each one's
	// outcome follows the IAK row tpm status reports: present key, present
	// certificate, or the refusal when they are absent.
	status, err := adapter.Status(ctx)
	require.NoError(t, err)
	iak, ok := status.Object("IAK")
	require.True(t, ok, "tpm status lists the IAK row")

	t.Run("IAKInfo", func(t *testing.T) {
		info, err := adapter.IAKInfo(ctx)
		if !iak.HandlePresent {
			require.Error(t, err, "GetIAKInfo fails when tpm status reports no IAK")
			return
		}
		require.NoError(t, err)
		assert.True(t, info.Exists)
		assert.NotEmpty(t, info.Algorithm)
		assert.Contains(t, info.PublicKeyPEM, "PUBLIC KEY")
		assert.Equal(t, iak.CertPresent, info.HasCertificate,
			"GetIAKInfo and tpm status agree on the IAK certificate")
	})

	t.Run("IAKCSR", func(t *testing.T) {
		const commonName = "identity-cli-iak"
		csr, err := adapter.IAKCSR(ctx, commonName)
		if !iak.HandlePresent {
			require.Error(t, err, "CreateIAKCSR fails when tpm status reports no IAK")
			return
		}
		require.NoError(t, err)
		block, _ := pem.Decode(csr.CSRPEM)
		require.NotNil(t, block, "CreateIAKCSR returns a PEM block")
		assert.Equal(t, "CERTIFICATE REQUEST", block.Type)
		req, err := x509.ParseCertificateRequest(block.Bytes)
		require.NoError(t, err)
		assert.Equal(t, commonName, req.Subject.CommonName)
		assert.NoError(t, req.CheckSignature(), "the IAK signed the CSR")
	})

	t.Run("IAKCert", func(t *testing.T) {
		cert, err := adapter.IAKCert(ctx)
		if !iak.CertPresent {
			require.Error(t, err, "GetIAKCertificate fails when tpm status reports no IAK certificate")
			return
		}
		require.NoError(t, err)
		block, _ := pem.Decode([]byte(cert.CertificatePEM))
		require.NotNil(t, block, "GetIAKCertificate returns a PEM block")
		_, err = x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
	})

	t.Run("IAKDeleteRefused", func(t *testing.T) {
		// DeleteIAK refuses on every transport and changes nothing, whatever
		// the daemon holds.
		_, err := adapter.IAKDelete(ctx)
		require.Error(t, err, "tpm iak delete exits non-zero")
		assert.Contains(t, err.Error(), "key delete refused")

		after, err := adapter.Status(ctx)
		require.NoError(t, err)
		row, ok := after.Object("IAK")
		require.True(t, ok)
		assert.Equal(t, iak.HandlePresent, row.HandlePresent, "the refused delete left the IAK in place")
		assert.Equal(t, iak.CertPresent, row.CertPresent, "the refused delete left the IAK certificate in place")
	})

	// The install subtests write back only the certificate the daemon
	// already returned, so the shared daemon's identity is the same after
	// them; a malformed PEM is refused and changes nothing.
	idevid, ok := status.Object("IDevID")
	require.True(t, ok, "tpm status lists the IDevID row")

	t.Run("IAKInstall", func(t *testing.T) {
		installRoundTrip(ctx, t, adapter, "IAK", iak, adapter.IAKCert, adapter.IAKInstall)
	})

	t.Run("IDevIDInstall", func(t *testing.T) {
		installRoundTrip(ctx, t, adapter, "IDevID", idevid, adapter.IDevIDCert, adapter.IDevIDInstall)
	})

	// LDevIDCreate drives only the refusal. CreateLDevID with an IDevID
	// certificate held would write a persistent key at 0x81010102 on the
	// shared daemon, and the suite's test/integration/config.yaml provisions
	// no IDevID certificate. The precondition fails loudly rather than
	// skipping when a daemon does hold one (docs/plans/2055.md, Risks).
	require.False(t, idevid.CertPresent, "the tpm suite daemon holds no IDevID certificate; LDevIDCreate pins the refusal")
	t.Run("LDevIDCreate", func(t *testing.T) {
		// Pin the daemon's state at the start of the case: no IDevID
		// certificate, so CreateLDevID refuses before it creates a key
		// (no CA configured, or no proven IDevID) and writes nothing.
		start, err := adapter.Status(ctx)
		require.NoError(t, err)
		pinned, ok := start.Object("IDevID")
		require.True(t, ok)
		require.False(t, pinned.CertPresent, "the daemon holds no IDevID certificate at the start of the case")

		out := filepath.Join(t.TempDir(), "ldevid.pem")
		_, err = adapter.LDevIDCreate(ctx, "identity-cli-ldevid", out)
		require.Error(t, err, "tpm idevid ldevid create exits non-zero without an IDevID certificate")
		assert.Contains(t, err.Error(), "failed to create LDevID")
		assert.NoFileExists(t, out, "a refused LDevID writes no certificate")
		assert.NoFileExists(t, out+".csr", "a refused LDevID writes no CSR")

		after, err := adapter.Status(ctx)
		require.NoError(t, err)
		row, ok := after.Object("IDevID")
		require.True(t, ok)
		assert.Equal(t, idevid.HandlePresent, row.HandlePresent, "the refused LDevID left the IDevID as it was")
		assert.False(t, row.CertPresent, "the refused LDevID installed no IDevID certificate")
	})
}

// installRoundTrip drives one certificate install verb: a malformed PEM is
// refused and leaves the status row as it was; when the row shows a
// certificate, that same certificate is installed back and read back
// unchanged.
func installRoundTrip(
	ctx context.Context,
	t *testing.T,
	adapter IdentityCommands,
	name string,
	before IdentityObjectStatus,
	read func(context.Context) (*IdentityCertResult, error),
	install func(context.Context, string) (*IdentityInstallResult, error),
) {
	t.Helper()

	_, err := install(ctx, "not a certificate")
	require.Error(t, err, "tpm %s install refuses a file with no PEM certificate", name)
	after, err := adapter.Status(ctx)
	require.NoError(t, err)
	row, ok := after.Object(name)
	require.True(t, ok)
	assert.Equal(t, before.HandlePresent, row.HandlePresent, "the refused %s install left the key as it was", name)
	assert.Equal(t, before.CertPresent, row.CertPresent, "the refused %s install left the certificate as it was", name)

	if !before.CertPresent {
		return
	}
	cert, err := read(ctx)
	require.NoError(t, err, "tpm status shows a %s certificate, so it reads back", name)
	result, err := install(ctx, cert.CertificatePEM)
	require.NoError(t, err, "tpm %s install takes back the certificate the daemon returned", name)
	assert.True(t, result.Installed, "tpm %s install reports the certificate installed", name)

	again, err := read(ctx)
	require.NoError(t, err)
	assert.Equal(t, cert.CertificatePEM, again.CertificatePEM, "the %s certificate is the one installed back", name)
}
