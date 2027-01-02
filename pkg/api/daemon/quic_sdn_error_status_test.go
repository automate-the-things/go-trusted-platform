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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHandleSDNSetVLAN_ErrorStatus checks that a VLAN that cannot be set is
// answered with the status of its cause.
func TestHandleSDNSetVLAN_ErrorStatus(t *testing.T) {
	cases := map[string]struct {
		vlan  uint16
		setup func(*SDNService, *MockOVSClientInterface)
		want  byte
	}{
		"vlan out of range": {vlan: 4096, want: quicwire.StatusInvalidArgument},
		"vlan exists": {
			vlan: 100,
			setup: func(svc *SDNService, _ *MockOVSClientInterface) {
				svc.vlans["br0:100"] = &vlanResource{id: "vlan-br0-100", vlanID: 100}
			},
			want: quicwire.StatusAlreadyExists,
		},
		"switch unreachable": {
			vlan: 100,
			setup: func(_ *SDNService, client *MockOVSClientInterface) {
				client.setPortVLANErr = ovs.ErrConnectionClosed
			},
			want: quicwire.StatusUnavailable,
		},
		"switch refuses": {
			vlan: 100,
			setup: func(_ *SDNService, client *MockOVSClientInterface) {
				client.setPortVLANErr = errors.New("switch refused the tag")
			},
			want: quicwire.StatusInternalError,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			client := NewMockOVSClientInterface()
			svc := newTestSDNServiceWithMock(t, client)
			seedBridge(t, svc, "br0")
			seedPort(t, svc, "br0", "eth0")
			if tc.setup != nil {
				tc.setup(svc, client)
			}
			handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICSDNService(svc))
			payload, err := quicwire.EncodePayload(&SDNSetVLANRequest{PortName: "eth0", VLAN: tc.vlan})
			require.NoError(t, err)

			resp := handler.handleSDNSetVLAN(context.Background(), &quicwire.Request{
				Opcode: quicwire.OpSDNSetVLAN, Payload: payload,
			})

			assert.Equal(t, tc.want, resp.Status, "payload: %s", resp.Payload)
		})
	}
}

// TestHandleSDNGetMetrics_ListingFails checks that a listing that fails fails
// the call instead of counting as zero.
func TestHandleSDNGetMetrics_ListingFails(t *testing.T) {
	for name, fail := range map[string]func(*MockOVSClientInterface, error){
		"bridges": func(c *MockOVSClientInterface, err error) { c.listBridgesErr = err },
		"flows":   func(c *MockOVSClientInterface, err error) { c.listFlowsErr = err },
		"ports":   func(c *MockOVSClientInterface, err error) { c.listPortsErr = err },
	} {
		t.Run(name, func(t *testing.T) {
			client := NewMockOVSClientInterface()
			client.AddBridgeToMock("br0", &ovs.Bridge{UUID: "uuid-0", Name: "br0"})
			fail(client, errors.New("switch gives no answer"))
			handler := newTestQUICServiceHandler(logging.DefaultLogger(),
				WithQUICSDNService(newTestSDNServiceWithMock(t, client)))

			resp := handler.handleSDNGetMetrics(context.Background(), &quicwire.Request{Opcode: quicwire.OpSDNGetMetrics})

			assert.Equal(t, quicwire.StatusInternalError, resp.Status)
			assert.Contains(t, string(resp.Payload), "switch gives no answer")
		})
	}
}
