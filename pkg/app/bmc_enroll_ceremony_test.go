package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// errHarnessTLS is the trust failure the fake resolver reports, so the BMC
// ceremonies stop at their first network step.
var errHarnessTLS = errors.New("harness: no BMC trust")

// newDANEHarness is the stores harness with the template's internal zone
// served by the DNS service and DANE publishing enabled.
func newDANEHarness(t *testing.T) *App {
	t.Helper()
	a := newStoresHarness(t)
	a.DNSConfig.DANE = &dns.DANEConfig{Enabled: true, AutoGenerate: true}
	_, err := a.ServiceRegistry()
	require.NoError(t, err)
	require.NotNil(t, a.DNSService)
	return a
}

// harnessBMCConfig is a valid Redfish BMC on a closed local port with
// dns-01 certificate management, so the ceremonies build every collaborator
// and fail at their first connection.
func harnessBMCConfig() *bmc.Config {
	return &bmc.Config{
		Address:     "127.0.0.1",
		Port:        1,
		Protocol:    bmc.ProtocolRedfish,
		Certificate: &bmc.Identity{Valid: 30, ACME: &bmc.ACMEConfig{Challenge: "dns-01"}},
		Key:         fromCommonKeyConfig(harnessWebService("bmc", "bmc.integration.internal").Key),
	}
}

func TestCoverage964b_EnrollBMC(t *testing.T) {
	ctx := context.Background()

	t.Run("nil config", func(t *testing.T) {
		_, err := (&App{}).EnrollBMC(ctx, 1, nil, nil)
		require.ErrorAs(t, err, new(bmc.ErrNilConfig))
	})
	t.Run("no trust resolver", func(t *testing.T) {
		_, err := (&App{Logger: logging.DefaultLogger()}).EnrollBMC(ctx, 1, &bmc.Config{Address: "127.0.0.1"}, nil)
		require.ErrorAs(t, err, new(ErrBMCEnrollNoTrustResolver))
	})
	t.Run("no device named or enrolled is refused before the BMC is touched", func(t *testing.T) {
		a := newDANEHarness(t)
		a.trustResolver = &fakeResolver{tlsErr: errHarnessTLS}
		result, err := a.EnrollBMC(ctx, 3, harnessBMCConfig(), nil)
		require.ErrorAs(t, err, new(ErrBMCEnrollNoDevice))
		require.Nil(t, result)
	})
	t.Run("trust failure stops the ceremony at its first step", func(t *testing.T) {
		a := newDANEHarness(t)
		a.trustResolver = &fakeResolver{tlsErr: errHarnessTLS}
		require.NoError(t, a.saveDeviceForEnroll(ctx, &entities.Device{ID: 7}))
		cfg := harnessBMCConfig()
		// 3 is the BMC profile ID; the enrollment names device 7.
		result, err := a.EnrollBMC(ctx, 3, cfg, &BMCEnrollOptions{DeviceID: 7})
		require.ErrorIs(t, err, errHarnessTLS)
		require.NotNil(t, result)
		require.Equal(t, uint64(7), result.DeviceID)
		require.NotEmpty(t, result.Steps)
		require.Equal(t, "trust", result.Steps[0].Name)
		require.False(t, result.Steps[0].OK)
		_, wired := cfg.TLS.(*resolverTLSProvider)
		require.True(t, wired, "the BMC connections use the resolver's BMC trust chain")
	})
}

func TestCoverage964d_UpdateTOFUPin(t *testing.T) {
	ctx := context.Background()
	sum := sha256.Sum256([]byte("bmc spki"))
	spki := hex.EncodeToString(sum[:])

	t.Run("without the QuicBaaS factory nothing is stored", func(t *testing.T) {
		a := &App{Logger: logging.DefaultLogger(), daoFactory: foreignFactory{}}
		assert.NoError(t, a.updateTOFUPin(ctx, "bmc-1.example", 443, spki, "fp"))
	})
	t.Run("a pin-store failure is returned", func(t *testing.T) {
		// The memory harness's embedded transport has no parameter store,
		// so the put is refused; the refusal must reach the caller.
		a := newStoresHarness(t)
		err := a.updateTOFUPin(ctx, "bmc-1.example", 443, spki, "cert-fp")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "trust/tofu/pins/bmc-1.example:443")
	})
}
