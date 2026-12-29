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

package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVTPMExport_FailureHalfWayBreaksTheConnection drives the export through
// the daemon's whole middleware chain: no middleware may turn the handler's
// abort into a reply that ends normally.
func TestVTPMExport_FailureHalfWayBreaksTheConnection(t *testing.T) {
	for name, compress := range map[string]bool{"plain": false, "compressed": true} {
		t.Run(name, func(t *testing.T) {
			config := DefaultConfig()
			config.RESTConfig.EnableCORS = true
			config.RESTConfig.EnableCompression = compress
			s, err := NewRESTServer(config, &Service{}, slog.New(slog.DiscardHandler))
			require.NoError(t, err)

			var fail atomic.Bool
			fail.Store(true)
			require.NoError(t, s.SetVTPMService(&mockVTPMService{
				exportBundleFunc: func(_ context.Context, _ string, w io.Writer) error {
					if _, err := w.Write(make([]byte, 64<<10)); err != nil {
						return err
					}
					if fail.Load() {
						return errors.New("read bundle file")
					}
					return nil
				},
			}, s6RESTGuard()))
			srv := httptest.NewServer(s.server.Handler)
			defer srv.Close()

			export := func() (int, error) {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v1/vtpm/bundles/b1/export", nil)
				require.NoError(t, err)
				req.Header.Set("Authorization", "Bearer "+s6OperatorToken)
				resp, err := srv.Client().Do(req)
				if err != nil {
					return 0, err
				}
				defer resp.Body.Close()
				assert.Equal(t, http.StatusOK, resp.StatusCode)
				body, err := io.ReadAll(resp.Body)
				return len(body), err
			}

			_, err = export()
			assert.Error(t, err, "a truncated archive must not end as a complete response")

			fail.Store(false)
			n, err := export()
			require.NoError(t, err)
			assert.Equal(t, 64<<10, n)
		})
	}
}
