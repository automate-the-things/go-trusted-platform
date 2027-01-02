package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCoverage964b_InitBarrierWithoutConfig asserts that a barrier manager is
// never created without its configuration.
func TestCoverage964b_InitBarrierWithoutConfig(t *testing.T) {
	a := newStoresHarness(t)
	err := a.initBarrier(context.Background())
	require.ErrorAs(t, err, new(ErrBarrierInit))
	require.Nil(t, a.barrier)
}
