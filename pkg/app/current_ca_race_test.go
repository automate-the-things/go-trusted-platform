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

package app

import (
	"context"
	"errors"
	"sync"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// quoteRefusingCA is a CA whose VerifyQuote refuses every quote.
type quoteRefusingCA struct {
	quicbaasca.CACertificateAuthority
}

func (quoteRefusingCA) VerifyQuote(*xkmssdk.KeyAttributes, *xkmssdk.Quote, []byte) error {
	return errors.New("quote refused")
}

// A runtime InitCA publishes App.CA while the daemon serves: a request path
// that reads App.CA must read it through CurrentCA, under appCAMu. Under the
// race detector (make test-race) a direct read here is reported as a race.
func TestVerifyLocalQuote_ReadsTheCAUnderTheLockWhileItIsPublished(t *testing.T) {
	app := &App{Logger: logging.DefaultLogger()}
	app.publishCA(quoteRefusingCA{})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			app.publishCA(quoteRefusingCA{})
		}
	}()
	for i := 0; i < 200; i++ {
		err := app.VerifyLocalQuote(context.Background(), &xkmssdk.KeyAttributes{}, xkmssdk.Quote{}, []byte("nonce"))
		require.ErrorIs(t, err, ErrInvalidLocalAttestationSignature)
	}
	wg.Wait()
}
