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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The container view carries what the instance holds: the image from the
// runtime's metadata, the labels and the start time.
func TestInstanceToContainerProto_CarriesImageLabelsAndStart(t *testing.T) {
	service := createTestComputeService(t)
	started := time.Date(2025, time.March, 4, 5, 6, 7, 0, time.UTC)

	container := service.instanceToContainerProto(&compute.Instance{
		ID:        "ctr-1",
		Name:      "web",
		State:     compute.StateRunning,
		StartedAt: started,
		Metadata:  map[string]string{"image": "registry.example.test/web:1.2"},
		Config:    &compute.InstanceConfig{Labels: map[string]string{"tier": "front"}},
	})

	require.NotNil(t, container.GetConfig())
	assert.Equal(t, "web", container.GetConfig().GetName())
	assert.Equal(t, "registry.example.test/web:1.2", container.GetConfig().GetImage())
	assert.Equal(t, map[string]string{"tier": "front"}, container.GetConfig().GetLabels())
	require.NotNil(t, container.GetStartedAt())
	assert.True(t, started.Equal(container.GetStartedAt().AsTime()))
}

// A container that has not started has no start time, and one without a name
// still shows its image.
func TestInstanceToContainerProto_UnstartedUnnamedContainer(t *testing.T) {
	service := createTestComputeService(t)

	container := service.instanceToContainerProto(&compute.Instance{
		ID:       "ctr-2",
		State:    compute.StateStopped,
		Metadata: map[string]string{"image": "registry.example.test/job:2"},
	})

	assert.Nil(t, container.GetStartedAt())
	require.NotNil(t, container.GetConfig())
	assert.Empty(t, container.GetConfig().GetName())
	assert.Equal(t, "registry.example.test/job:2", container.GetConfig().GetImage())
}

// The SDK reads the same container from the container_get tool as from the
// gRPC service. The tool's times have whole seconds, so the instance's do too.
func TestContainerView_MCPMatchesGRPC(t *testing.T) {
	created := time.Date(2025, time.March, 4, 5, 6, 0, 0, time.UTC)
	for name, instance := range map[string]*compute.Instance{
		"running": {
			Name: "web", State: compute.StateRunning, StartedAt: created.Add(7 * time.Second),
			Metadata: map[string]string{"image": "registry.example.test/web:1.2"},
			Config:   &compute.InstanceConfig{Labels: map[string]string{"tier": "front"}},
		},
		"never started": {
			Name: "job", State: compute.StateStopped,
			Metadata: map[string]string{"image": "registry.example.test/job:2"},
		},
		"image only":  {State: compute.StateStopped, Metadata: map[string]string{"image": "registry.example.test/job:2"}},
		"labels only": {State: compute.StateStopped, Config: &compute.InstanceConfig{Labels: map[string]string{"tier": "front"}}},
		"bare":        {State: compute.StateStopped},
	} {
		t.Run(name, func(t *testing.T) {
			provider, service, orchestrator := newComputeParityPair()
			instance.ID, instance.Type = "ctr-1", compute.ComputeTypeContainer
			instance.CreatedAt, instance.UpdatedAt = created, created
			orchestrator.instances[instance.ID] = instance

			viaMCP, err := dialComputeMCP(t, provider, service).GetContainer(context.Background(), instance.ID)
			require.NoError(t, err)

			viaGRPC := service.instanceToContainerProto(instance)
			assert.True(t, proto.Equal(viaGRPC, viaMCP), "gRPC: %v\nMCP:  %v", viaGRPC, viaMCP)
		})
	}
}

// A container lookup answers only containers: the ID of a VM, or of an
// instance of no known type, gets the answer a missing container gets.
func TestGetContainer_OtherInstanceTypesAreNotFound(t *testing.T) {
	for _, computeType := range []compute.ComputeType{compute.ComputeTypeVM, ""} {
		t.Run("type "+string(computeType), func(t *testing.T) {
			provider, service, orchestrator := newComputeParityPair()
			orchestrator.instances["vm-1"] = &compute.Instance{
				ID:        "vm-1",
				Name:      "db",
				Type:      computeType,
				State:     compute.StateRunning,
				StartedAt: time.Now(),
				Config:    &compute.InstanceConfig{Labels: map[string]string{"tier": "secret"}},
			}

			response, err := service.GetContainer(context.Background(), &platformv1.GetContainerRequest{Id: "vm-1"})
			assert.Nil(t, response)
			assert.Equal(t, codes.NotFound, status.Code(err))
			assert.Equal(t, "container not found: vm-1", status.Convert(err).Message())

			result, err := provider.ContainerGet(context.Background(), "vm-1")
			assert.Nil(t, result)
			assert.Equal(t, ErrContainerNotFound{ContainerID: "vm-1"}, err)
		})
	}
}
