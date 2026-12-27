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

//go:build codec_msgpack

package quic

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGatewayTransport_LargeIPAMLists serves lists too large for one frame
// over a real QUIC connection. Asked for whole, each is refused with a status
// rather than a stream that closes empty; asked for in pages, it arrives
// complete and in order, whatever order the service returned it in.
func TestGatewayTransport_LargeIPAMLists(t *testing.T) {
	const (
		entries  = 40
		pageSize = 15
	)
	filler := strings.Repeat("x", int(quicwire.MaxPayloadSize)/entries+1)

	handler, service := createTestGatewayHandler()
	service.ipamPoolsResp, service.allocationsResp = nil, nil
	wantIDs := make([]string, entries)
	for i := range entries {
		wantIDs[i] = fmt.Sprintf("entry-%02d", i)
	}
	for i := entries - 1; i >= 0; i-- {
		service.ipamPoolsResp = append(service.ipamPoolsResp,
			&IPAMPoolInfo{ID: wantIDs[i], Description: filler})
		service.allocationsResp = append(service.allocationsResp,
			&IPAllocationInfo{ID: wantIDs[i], PoolID: "pool", Hostname: filler})
	}
	client := gatewayTransportClient(t, handler)

	for _, tc := range []struct {
		name string
		// list asks for one page and returns its IDs and the reported total.
		list func(offset, limit int32) ([]string, int32, error)
	}{
		{name: "pools", list: func(offset, limit int32) ([]string, int32, error) {
			var reply GatewayListIPAMPoolsResponse
			err := sendGatewayList(t, client, quicwire.OpGatewayListIPAMPools,
				&GatewayListIPAMPoolsRequest{Offset: offset, Limit: limit}, &reply)
			ids := make([]string, 0, len(reply.Pools))
			for _, pool := range reply.Pools {
				ids = append(ids, pool.ID)
			}
			return ids, reply.Total, err
		}},
		{name: "allocations", list: func(offset, limit int32) ([]string, int32, error) {
			var reply GatewayListAllocationsResponse
			err := sendGatewayList(t, client, quicwire.OpGatewayListAllocations,
				&GatewayListAllocationsRequest{Offset: offset, Limit: limit}, &reply)
			ids := make([]string, 0, len(reply.Allocations))
			for _, allocation := range reply.Allocations {
				ids = append(ids, allocation.ID)
			}
			return ids, reply.Total, err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := tc.list(0, 0)
			var refusal *quicwire.ErrProtocol
			require.ErrorAs(t, err, &refusal, "no response frame came back")
			assert.Equal(t, quicwire.StatusResourceExhausted, refusal.Status)
			assert.Contains(t, refusal.Message, "limit and offset")

			var got []string
			for len(got) < entries {
				ids, total, err := tc.list(int32(len(got)), pageSize)
				require.NoError(t, err)
				require.Equal(t, int32(entries), total)
				require.NotEmpty(t, ids)
				got = append(got, ids...)
			}
			assert.Equal(t, wantIDs, got)
		})
	}
}

func TestBoundedResponse(t *testing.T) {
	t.Parallel()

	assert.Nil(t, boundedResponse(nil))

	largest := &quicwire.Response{Status: quicwire.StatusOK, Payload: make([]byte, quicwire.MaxPayloadSize)}
	assert.Same(t, largest, boundedResponse(largest))

	size := int(quicwire.MaxPayloadSize) + 1
	refused := boundedResponse(&quicwire.Response{Status: quicwire.StatusOK, Payload: make([]byte, size)})
	assert.Equal(t, quicwire.StatusResourceExhausted, refused.Status)
	assert.Equal(t, ErrResponseTooLarge{Size: size}.Error(), string(refused.Payload))
}

// gatewayTransportClient serves handler on a loopback QUIC listener and
// returns a client connected to it.
func gatewayTransportClient(t *testing.T, handler Handler) *quicwire.Client {
	t.Helper()

	serverTLS := generateTestTLSConfig()
	serverTLS.NextProtos = []string{quicwire.ALPNProtocol}
	srv, err := NewServer(&ServerConfig{ListenAddr: "127.0.0.1:0", TLSConfig: serverTLS}, WithHandler(handler))
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	clientTLS := generateTestClientTLSConfig(serverTLS)
	clientTLS.NextProtos = []string{quicwire.ALPNProtocol}
	client, err := quicwire.NewClient(&quicwire.ClientConfig{
		ServerAddr: srv.ListenAddr(),
		Timeout:    30 * time.Second,
		TLSConfig:  clientTLS,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// sendGatewayList sends one list request and decodes an accepted reply.
func sendGatewayList(t *testing.T, client *quicwire.Client, opcode byte, req, reply any) error {
	t.Helper()

	payload, err := quicwire.EncodePayload(req)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := client.SendRequest(ctx, opcode, payload)
	if err != nil {
		return err
	}
	require.NoError(t, quicwire.DecodePayload(resp.Payload, reply))
	return nil
}
