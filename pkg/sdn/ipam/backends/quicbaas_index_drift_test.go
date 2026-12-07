package backends

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The raw-KV pool update and its ipam_index rename rows are retired (an
// update without a qrdb entity store is refused, see
// TestQuicBaaSBackend_NoStore_UpdatePoolRefused), so the rename drift tests
// that lived here went with them. A raw pool record still read by ID must
// not resolve under another ID whose FNV hash it shares.
func TestQuicBaaSBackend_GetPool_HashCollisionIsNotFound(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)

	data, err := json.Marshal(&ipam.Pool{
		ID:   "p-b",
		Name: "b",
		CIDR: netip.MustParsePrefix("10.40.0.0/24"),
	})
	require.NoError(t, err)
	require.NoError(t, client.Put(ctx, entityTypePool, stringToID("p-a"), data))

	_, err = backend.GetPool(ctx, "p-a")
	assert.Equal(t, ipam.ErrPoolNotFound, err)
}
