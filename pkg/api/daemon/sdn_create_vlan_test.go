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
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// vlanPorts is a switch whose ports keep the VLAN tag they are given.
type vlanPorts struct {
	tags    map[string]int64
	failSet func(ctx context.Context, port string, tag int64) error
}

func (p *vlanPorts) service() *SDNService {
	client := NewConfigurableMockOVSClient()
	client.OnGetPort(func(_ context.Context, name string) (*ovs.Port, error) {
		tag, ok := p.tags[name]
		if !ok {
			return nil, ovs.ErrPortNotFound
		}
		return &ovs.Port{Name: name, Tag: tag}, nil
	})
	client.OnSetPortVLAN(func(ctx context.Context, name string, tag int64) error {
		if err := p.failSet(ctx, name, tag); err != nil {
			return err
		}
		if _, ok := p.tags[name]; !ok {
			return ovs.ErrPortNotFound
		}
		p.tags[name] = tag
		return nil
	})
	svc := newTestSDNService(client)
	svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}
	return svc
}

func createVLAN100(ctx context.Context, svc *SDNService, ports ...string) error {
	_, err := svc.CreateVLAN(ctx, &platformv1.CreateVLANRequest{
		Config: &platformv1.VLANConfig{BridgeId: "br0", VlanId: 100, Ports: ports},
	})
	return err
}

// TestCreateVLAN_FailedPortRestoresEarlierPorts checks that a VLAN that could
// not be set on every port is left on none, also when the request was
// cancelled meanwhile.
func TestCreateVLAN_FailedPortRestoresEarlierPorts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ports := &vlanPorts{tags: map[string]int64{"p0": 20, "p1": 0, "p2": 30}}
	ports.failSet = func(ctx context.Context, port string, _ int64) error {
		if port == "p2" {
			cancel()
			return errors.New("switch refused the tag")
		}
		return ctx.Err()
	}
	svc := ports.service()

	err := createVLAN100(ctx, svc, "p0", "p1", "p2")

	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "failed to set VLAN on port p2")
	assert.Equal(t, map[string]int64{"p0": 20, "p1": 0, "p2": 30}, ports.tags)
	assert.Empty(t, svc.vlans)
}

// TestCreateVLAN_NamesPortsNotRestored checks that the answer names a port
// that still carries the VLAN.
func TestCreateVLAN_NamesPortsNotRestored(t *testing.T) {
	ports := &vlanPorts{tags: map[string]int64{"p0": 20, "p1": 0}}
	ports.failSet = func(_ context.Context, port string, tag int64) error {
		if port == "p1" || tag == 20 {
			return errors.New("switch refused the tag")
		}
		return nil
	}

	err := createVLAN100(context.Background(), ports.service(), "p0", "p1")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "VLAN 100 is still set on p0")
}

// TestCreateVLAN_PortErrorCodes checks that a port error keeps its own code.
func TestCreateVLAN_PortErrorCodes(t *testing.T) {
	for want, cause := range map[codes.Code]error{
		codes.NotFound:    ovs.ErrPortNotFound,
		codes.Unavailable: ovs.ErrConnectionClosed,
		codes.Internal:    errors.New("switch refused the tag"),
	} {
		t.Run(want.String(), func(t *testing.T) {
			ports := &vlanPorts{
				tags:    map[string]int64{"p0": 0},
				failSet: func(context.Context, string, int64) error { return fmt.Errorf("set tag: %w", cause) },
			}
			assert.Equal(t, want, status.Code(createVLAN100(context.Background(), ports.service(), "p0")))
		})
	}
}
