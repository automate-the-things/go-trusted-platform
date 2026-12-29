//go:build codec_json

package quicbaas

import (
	"context"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// The device entity types, for the external tests of this package.
const (
	EntityTypeDevice         = entityTypeDevice
	EntityTypeDeviceTemplate = entityTypeDeviceTemplate
)

// NewDeviceIndexTestFactory returns, for the external tests of this package,
// a factory on a started raw MockStorage and an index-serving qrdb store, its
// device DAO switch set to indexes, and a count of one entity type's records
// in each store.
func NewDeviceIndexTestFactory(t *testing.T, indexes bool) (f *Factory, rawCount, qrdbCount func(entityType string) int) {
	t.Helper()
	ctx := context.Background()
	raw := NewMockStorage()
	if err := raw.Start(ctx); err != nil {
		t.Fatalf("start mock storage: %v", err)
	}
	store := newIndexServingStore()
	f = &Factory{storage: raw, kvStore: store, logger: logging.DefaultLogger(), client: &Client{}, deviceIndexes: indexes}
	rawCount = raw.Count
	qrdbCount = func(entityType string) int {
		n := 0
		prefix := entityType + "/"
		if err := store.Scan(ctx, prefix, func(key string, _ []byte) error {
			if strings.HasPrefix(key, prefix) {
				n++
			}
			return nil
		}); err != nil {
			t.Fatalf("scan qrdb store: %v", err)
		}
		return n
	}
	return f, rawCount, qrdbCount
}
