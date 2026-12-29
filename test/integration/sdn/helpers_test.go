//go:build integration

package sdn

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestDefaultBridgeOptions_NamesTheBridgeByItsID guards the cross-transport
// matrix: the server names a bridge from Name, and the tests read and delete
// it by BridgeID, so the two must be the same unique string.
func TestDefaultBridgeOptions_NamesTheBridgeByItsID(t *testing.T) {
	opts := DefaultBridgeOptions("mx-br")

	assert.Equal(t, opts.BridgeID, opts.Name)
	assert.Contains(t, opts.Name, "mx-br-")
}

// TestDefaultBridgeOptions_EachCallIsUnique ensures two transports running
// the same test never ask for the same bridge name.
func TestDefaultBridgeOptions_EachCallIsUnique(t *testing.T) {
	first := DefaultBridgeOptions("mx-get")
	second := DefaultBridgeOptions("mx-get")

	assert.NotEqual(t, first.Name, second.Name)
}

// TestNextTestPoolCIDR_StaysInTheBenchmarkRange proves every pool the overlay
// IPAM tests can create is a /24 of 198.18.0.0/15 (RFC 2544). The address
// guard in pkg/arch reads dotted literals only, so it cannot see an address
// built from bytes (#3600).
func TestNextTestPoolCIDR_StaysInTheBenchmarkRange(t *testing.T) {
	benchmark := netip.MustParsePrefix("198.18.0.0/15")
	pools := []netip.Prefix{nextTestPoolCIDR()}
	for n := range uint32(256) {
		pools = append(pools, testPoolCIDR(n))
	}

	for _, pool := range pools {
		assert.Equal(t, 24, pool.Bits(), "pool %s", pool)
		assert.True(t, benchmark.Contains(pool.Addr()), "pool %s is outside %s", pool, benchmark)
	}
}
