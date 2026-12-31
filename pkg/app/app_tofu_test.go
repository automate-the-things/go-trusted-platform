package app

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
)

func TestCoverage964b_BuildTOFUResolverOpts(t *testing.T) {
	a := newStoresHarness(t)
	require.Nil(t, a.buildTOFUResolverOpts(), "the template's trust chain has no tofu")

	a.TrustConfig = &trust.Config{BMC: &trust.ScopeConfig{Strategies: []trust.Strategy{trust.StrategyTOFU}}}
	require.Len(t, a.buildTOFUResolverOpts(), 2, "pin store and confirm hook")

	noStore := &App{Logger: logging.DefaultLogger(), TrustConfig: a.TrustConfig}
	require.Nil(t, noStore.buildTOFUResolverOpts(), "no QuicBaaS factory, no pin store")
}
