package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
)

// TestCoverage964b_InitBarrierWithoutConfig asserts that a configuration
// without a barrier section has a barrier manager too: the built-in node is
// sealed by default. A section the manager refuses still creates none.
func TestCoverage964b_InitBarrierWithoutConfig(t *testing.T) {
	a := newStoresHarness(t)
	a.BarrierConfig = &barrier.Config{SealStrategy: "no-such-strategy"}
	require.ErrorAs(t, a.initBarrier(context.Background()), new(ErrBarrierInit))
	require.Nil(t, a.barrier)

	a.BarrierConfig = nil
	require.NoError(t, a.initBarrier(context.Background()))
	require.NotNil(t, a.barrier)
	assert.True(t, a.barrier.IsInitialized())
	assert.False(t, a.barrier.IsSealed(), "the test node was opened with its secret")
}
