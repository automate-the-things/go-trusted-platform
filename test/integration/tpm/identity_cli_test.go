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
// daemon: the reads, a CSR, and the DeleteIAK refusal. The writing subtests
// (IAK generate, IAK install, IDevID install, LDevID create) wait until the
// daemon's identity state at start is pinned (docs/plans/2055.md, Risks).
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
}
