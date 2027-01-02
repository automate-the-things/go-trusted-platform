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

package provisioning

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestFetchBootCertificate_CancelEndsExchange checks that a cancelled boot
// request returns at once, whether the server has sent nothing yet or stopped
// in the middle of its answer.
func TestFetchBootCertificate_CancelEndsExchange(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, answer := range map[string]string{
		"before the answer": "",
		"within the answer": `{"identity":`,
	} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if answer != "" {
					_, _ = w.Write([]byte(answer))
					_ = http.NewResponseController(w).Flush()
				}
				cancel()
				<-release
			}))
			defer srv.Close()
			defer close(release)
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())

			done := make(chan error, 1)
			go func() {
				_, err := FetchBootCertificate(ctx, srv.URL, roots, "node-1", signer, time.Hour)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrConnectionFailed) {
					t.Errorf("err = %v, want ErrConnectionFailed caused by the cancel", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("a cancelled boot request waits for its timeout")
			}
		})
	}
}
