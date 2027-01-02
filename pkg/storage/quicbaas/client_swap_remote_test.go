// Copyright (c) 2026 Automate The Things, LLC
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

package quicbaas

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	quicbaasErrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// swapTransport is a remote SDK transport that serves the KV transaction
// under the gRPC method name and records what it was sent.
type swapTransport struct {
	quicbaassdk.Transport
	methods []string
	sent    *service.TransactionRequest
}

func (t *swapTransport) Request(_ context.Context, svc, method string, req interface{}) (interface{}, error) {
	t.methods = append(t.methods, svc+"/"+method)
	if method != "Transaction" {
		return nil, quicbaasErrors.NewUnimplemented("kvHandler.handleRequest", "unsupported method: "+method)
	}
	t.sent = req.(*service.TransactionRequest)
	return &service.TransactionResponse{Succeeded: true}, nil
}

type swapSDK struct {
	quicbaassdk.Client
	t *swapTransport
}

func (c swapSDK) Transport() quicbaassdk.Transport { return c.t }

// A client on a remote transport has no embedded service: its swap is the
// KV transaction sent through the SDK transport, as SDKStorage's is (#3359).
func TestClient_SwapRecord_RemoteGoesThroughTheSDKTransport(t *testing.T) {
	transport := &swapTransport{}
	client := &Client{sdk: swapSDK{t: transport}}

	swapped, err := client.swapRecord(context.Background(), "Invitation", 7, 0, []byte("old"), []byte("new"))

	require.NoError(t, err)
	assert.True(t, swapped)
	assert.Equal(t, []string{"quicbaas.Transaction/Execute", "quicbaas.Transaction/Transaction"}, transport.methods)
	require.NotNil(t, transport.sent)
	require.Len(t, transport.sent.Compare, 1)
	assert.Equal(t, []byte("old"), transport.sent.Compare[0].Value)
	require.Len(t, transport.sent.Success, 1)
	assert.Equal(t, []byte("new"), transport.sent.Success[0].Data)
}

// A client with neither an embedded service nor an SDK client refuses.
func TestClient_SwapRecord_NoTransportRefuses(t *testing.T) {
	swapped, err := (&Client{}).swapRecord(context.Background(), "Invitation", 7, 0, nil, []byte("new"))
	assert.False(t, swapped)
	require.ErrorIs(t, err, errRecordSwapUnsupported)
}
