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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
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
