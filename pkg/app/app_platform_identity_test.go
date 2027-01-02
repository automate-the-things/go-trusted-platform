package app

import (
	"context"
	"testing"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoverage964c_CompletePlatformIdentity(t *testing.T) {
	ctx := context.Background()

	t.Run("a CA section without identities is refused", func(t *testing.T) {
		a := disklessApp(newBootingDisklessTPM(t).strictDisklessTPM)
		a.CAConfig = &trustedca.CAConfig{}

		attrs, err := a.CompletePlatformIdentity(ctx, nil, nil, &AppInitParams{})
		assert.Nil(t, attrs)
		require.ErrorIs(t, err, trustedca.CAErrInvalidConfig)
	})

	t.Run("a platform without an IDevID section completes without attributes", func(t *testing.T) {
		a := newCAHarness(t)
		so, user, err := a.ParsePINs([]byte(harnessSOPIN), []byte("123456"))
		require.NoError(t, err)
		require.NoError(t, a.provisionTPMHierarchies(so))
		provisionHarnessEKCert(t, a)
		a.TPMConfig.IDevID = nil
		a.WebServices = nil

		attrs, err := a.CompletePlatformIdentity(ctx, so, user, &AppInitParams{PlatformCA: 1})
		require.NoError(t, err)
		assert.Nil(t, attrs)
	})

	t.Run("a refused ACME enrollment keeps its typed error", func(t *testing.T) {
		a := newCAHarness(t)
		so, user, err := a.ParsePINs([]byte(harnessSOPIN), []byte("123456"))
		require.NoError(t, err)
		require.NoError(t, a.provisionTPMHierarchies(so))
		provisionHarnessEKCert(t, a)
		enrolling, _, _ := enrollingApp(t, "enroll-01")
		a.ACMEClient = &trustedca.ACMEClient{}
		a.ACMEConfig = enrolling.ACMEConfig
		a.ACMEConfig.Client.DirectoryURL = "https://acme.example/directory"
		var asked *trustedca.ACMEEnrollmentConfig
		a.enrollDevice = func(_ context.Context, cfg *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
			asked = cfg
			return nil, enrollmentRefused{reason: "EAB rejected"}
		}

		attrs, err := a.CompletePlatformIdentity(ctx, so, user, &AppInitParams{PlatformCA: 1})
		assert.Nil(t, attrs)
		require.ErrorAs(t, err, &enrollmentRefused{})
		require.NotNil(t, asked)
		assert.Equal(t, "enroll-01", asked.Challenge)
	})
}
