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

package app

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// noPreferredIPv4 is the address source of a host without an IPv4 route.
func noPreferredIPv4() net.IP { return nil }

// ekRequestingApp is a CA harness whose TPM has no EK certificate and whose
// ACME client is configured, so the certificate is requested by endorse-01.
// The request is recorded in the returned slice and refused.
func ekRequestingApp(t *testing.T, address string) (*App, *[]*trustedca.ACMEEnrollmentConfig) {
	t.Helper()
	a := newCAHarness(t)
	enrolling, _, _ := enrollingApp(t, "endorse-01")
	a.ACMEConfig = enrolling.ACMEConfig
	a.ACMEConfig.Client.Enrollment.IPAddress = address
	a.ACMEClient = &trustedca.ACMEClient{}
	asked := &[]*trustedca.ACMEEnrollmentConfig{}
	a.requestEKCert = func(_ context.Context, cfg *trustedca.ACMEEnrollmentConfig) (*x509.Certificate, error) {
		*asked = append(*asked, cfg)
		return nil, enrollmentRefused{reason: "stop after the request"}
	}
	return a, asked
}

func TestEnrollIdentity_NoPreferredAddressRefused(t *testing.T) {
	t.Run("nothing is enrolled", func(t *testing.T) {
		platform, tpm, ca := enrollingApp(t, "enroll-01")
		platform.ACMEConfig.Client.Enrollment.IPAddress = preferredIPMacro
		platform.preferredIPv4 = noPreferredIPv4
		asked := 0
		platform.enrollDevice = func(context.Context, *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
			asked++
			return enrolledCerts(t), nil
		}

		idevid, err := platform.EnrollIdentity(context.Background())

		assert.Nil(t, idevid)
		require.ErrorAs(t, err, &ErrNoPreferredIPv4{})
		assert.Zero(t, asked, "no enrollment may be requested")
		assert.Nil(t, tpm.storedIAK)
		assert.Nil(t, tpm.storedIDevID)
		assert.Empty(t, ca.imported)
	})

	t.Run("the ACME server is not contacted", func(t *testing.T) {
		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			http.Error(w, "refused", http.StatusForbidden)
		}))
		t.Cleanup(server.Close)
		platform, _, _ := enrollingApp(t, "enroll-01")
		platform.ACMEConfig.Client.DirectoryURL = server.URL
		platform.ACMEConfig.Client.Enrollment.IPAddress = preferredIPMacro
		platform.preferredIPv4 = noPreferredIPv4

		_, err := platform.EnrollIdentity(context.Background())

		require.ErrorAs(t, err, &ErrNoPreferredIPv4{})
		assert.Nil(t, platform.ACMEClient, "no ACME client may be built")
		assert.Zero(t, requests.Load())
	})
}

func TestEKCertificateRequest_NoPreferredAddressRefused(t *testing.T) {
	a, asked := ekRequestingApp(t, preferredIPMacro)
	a.preferredIPv4 = noPreferredIPv4

	cert, err := a.ImportEndorsementKeyCertificate(context.Background())

	assert.Nil(t, cert)
	require.ErrorAs(t, err, &ErrNoPreferredIPv4{})
	assert.Empty(t, *asked, "no EK certificate may be requested")
}

func TestEnrollIdentity_PreferredAddressUsed(t *testing.T) {
	platform, _, _ := enrollingApp(t, "enroll-01")
	platform.ACMEConfig.Client.Enrollment.IPAddress = preferredIPMacro
	platform.preferredIPv4 = func() net.IP { return net.IPv4(192, 0, 2, 10) }
	var asked *trustedca.ACMEEnrollmentConfig
	platform.enrollDevice = func(_ context.Context, cfg *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
		asked = cfg
		return enrolledCerts(t), nil
	}

	_, err := platform.EnrollIdentity(context.Background())

	require.NoError(t, err)
	require.NotNil(t, asked)
	assert.Equal(t, "192.0.2.10", asked.IPAddress)
}

func TestEKCertificateRequest_PreferredAddressUsed(t *testing.T) {
	a, asked := ekRequestingApp(t, preferredIPMacro)
	a.preferredIPv4 = func() net.IP { return net.IPv4(192, 0, 2, 10) }

	_, err := a.ImportEndorsementKeyCertificate(context.Background())

	require.ErrorAs(t, err, &enrollmentRefused{})
	require.Len(t, *asked, 1)
	assert.Equal(t, "192.0.2.10", (*asked)[0].IPAddress)
	assert.Equal(t, "endorse-01", (*asked)[0].Challenge)
}

// An address that is not the macro never needs the host's own address.
func TestEnrollment_ConfiguredAddressOnHostWithoutAddress(t *testing.T) {
	for name, address := range map[string]string{"literal": "192.0.2.20", "unset": ""} {
		t.Run(name+" address enrolls", func(t *testing.T) {
			platform, _, _ := enrollingApp(t, "enroll-01")
			platform.ACMEConfig.Client.Enrollment.IPAddress = address
			platform.preferredIPv4 = noPreferredIPv4
			var asked *trustedca.ACMEEnrollmentConfig
			platform.enrollDevice = func(_ context.Context, cfg *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
				asked = cfg
				return enrolledCerts(t), nil
			}

			_, err := platform.EnrollIdentity(context.Background())

			require.NoError(t, err)
			require.NotNil(t, asked)
			assert.Equal(t, address, asked.IPAddress)
		})
	}

	t.Run("literal address requests the EK certificate", func(t *testing.T) {
		a, asked := ekRequestingApp(t, "192.0.2.20")
		a.preferredIPv4 = noPreferredIPv4

		_, err := a.ImportEndorsementKeyCertificate(context.Background())

		require.ErrorAs(t, err, &enrollmentRefused{})
		require.Len(t, *asked, 1)
		assert.Equal(t, "192.0.2.20", (*asked)[0].IPAddress)
	})
}

func TestErrNoPreferredIPv4_Error(t *testing.T) {
	message := ErrNoPreferredIPv4{Setting: enrollmentIPSetting}.Error()
	assert.Contains(t, message, "no preferred IPv4 address was found")
	assert.Contains(t, message, "acme.client.enrollment.ip")
}
