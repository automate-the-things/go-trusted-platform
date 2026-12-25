//go:build codec_json

package quicbaas

import (
	"context"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// NewDeviceIndexTestFactory returns, for the external tests of this package,
// a factory on a started raw MockStorage and an index-serving qrdb store, its
// device DAO switch set to indexes, and a count of the device records in
// each store.
func NewDeviceIndexTestFactory(t *testing.T, indexes bool) (f *Factory, rawDevices, qrdbDevices func() int) {
	t.Helper()
	ctx := context.Background()
	raw := NewMockStorage()
	if err := raw.Start(ctx); err != nil {
		t.Fatalf("start mock storage: %v", err)
	}
	store := newIndexServingStore()
	f = &Factory{storage: raw, kvStore: store, logger: logging.DefaultLogger(), client: &Client{}, deviceIndexes: indexes}
	rawDevices = func() int { return raw.Count(entityTypeDevice) }
	qrdbDevices = func() int {
		n := 0
		prefix := entityTypeDevice + "/"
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
	return f, rawDevices, qrdbDevices
}
