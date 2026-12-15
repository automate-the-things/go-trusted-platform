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

package compute

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failingLaunchRegister refuses every Extend and records Releases.
type failingLaunchRegister struct {
	*memoryLaunchRegister
	released []string
}

var errRegisterDown = errors.New("launch register unavailable")

func (r *failingLaunchRegister) Extend(context.Context, string, LaunchEvent) error {
	return errRegisterDown
}

func (r *failingLaunchRegister) Release(ctx context.Context, unitID string) error {
	r.released = append(r.released, unitID)
	return r.memoryLaunchRegister.Release(ctx, unitID)
}

func TestCreateWithSpec_GPUInventoryInLaunchRecord(t *testing.T) {
	orch := newGPUOrchestrator(t, gpuDevice("0000:01:00.0"), gpuDevice("0000:02:00.0"))

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{GPUs: []string{"02:00.0", "01:00.0"}})
	require.NoError(t, err)

	rec, err := orch.LaunchRecord(context.Background(), inst.ID)
	require.NoError(t, err)
	assert.Equal(t, inst.ID, rec.UnitID)
	require.Len(t, rec.Events, 1)
	event := rec.Events[0]
	assert.Equal(t, LaunchEventGPUInventory, event.Type)

	var measured []GPUInventory
	require.NoError(t, json.Unmarshal(event.Data, &measured))
	require.Len(t, measured, 2)
	assert.Equal(t, "0000:01:00.0", measured[0].Address, "inventories are measured in address order")
	assert.Equal(t, "0000:02:00.0", measured[1].Address)
	for _, g := range inst.GPUs {
		assert.Contains(t, measured, g.Inventory, "the measured inventory is the manifest's")
	}

	digest := sha256.Sum256(event.Data)
	assert.Equal(t, hex.EncodeToString(digest[:]), event.Digest)
	value := sha256.Sum256(append(make([]byte, sha256.Size), digest[:]...))
	assert.Equal(t, hex.EncodeToString(value[:]), rec.Value, "the register is extended with the digest")

	again, err := gpuInventoryEvent(inst.GPUs)
	require.NoError(t, err)
	assert.Equal(t, event, again, "the measurement is canonical")
}

func TestCreateWithSpec_NoGPUNoLaunchEvent(t *testing.T) {
	orch := newGPUOrchestrator(t)

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{})
	require.NoError(t, err)

	rec, err := orch.LaunchRecord(context.Background(), inst.ID)
	require.NoError(t, err)
	assert.Empty(t, rec.Events)
}

func TestCreateWithSpec_LaunchRegisterRefusalRefusesUnit(t *testing.T) {
	orch := newGPUOrchestrator(t, gpuDevice("0000:01:00.0"))
	register := &failingLaunchRegister{memoryLaunchRegister: newMemoryLaunchRegister()}
	orch.launchRegister = register

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{GPUs: []string{"01:00.0"}})

	assert.Nil(t, inst)
	assert.ErrorIs(t, err, errRegisterDown)
	assert.Empty(t, orch.instances, "a unit whose GPUs are not measured is not created")
	assert.Len(t, register.released, 1)
}

// TestLaunchRegister_NoPublicSetter proves the launch-register backend is
// internal: the compute API has no method that replaces it.
func TestLaunchRegister_NoPublicSetter(t *testing.T) {
	_, ok := reflect.TypeOf(&QEMUOrchestrator{}).MethodByName("SetLaunchRegister")
	assert.False(t, ok, "the launch-register backend is not replaceable through the compute API")
}

func TestLaunchRecord_ReleasedOnDelete(t *testing.T) {
	orch := newGPUOrchestrator(t, gpuDevice("0000:01:00.0"))
	register := newMemoryLaunchRegister()
	orch.launchRegister = register
	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{GPUs: []string{"01:00.0"}})
	require.NoError(t, err)

	require.NoError(t, orch.Delete(context.Background(), inst.ID))

	assert.Empty(t, register.records, "a deleted unit's launch record is released")
	_, err = orch.LaunchRecord(context.Background(), inst.ID)
	assert.ErrorIs(t, err, ErrInstanceNotFound)
	_, err = orch.LaunchRecord(context.Background(), "")
	assert.ErrorIs(t, err, ErrInvalidInstanceID)
}

func TestMemoryLaunchRegister(t *testing.T) {
	r := newMemoryLaunchRegister()
	ctx := context.Background()
	assert.Error(t, r.Extend(ctx, "u", LaunchEvent{Type: "x", Digest: "not hex"}))
	assert.Error(t, r.Extend(ctx, "u", LaunchEvent{Type: "x", Digest: "abcd"}))

	data := []byte("measured")
	sum := sha256.Sum256(data)
	require.NoError(t, r.Extend(ctx, "u", LaunchEvent{Type: "x", Digest: hex.EncodeToString(sum[:]), Data: data}))
	data[0] = 'M'

	rec, err := r.Record(ctx, "u")
	require.NoError(t, err)
	assert.Equal(t, []byte("measured"), rec.Events[0].Data, "the register keeps its own copy")
	rec.Events[0].Data[0] = 'M'
	again, err := r.Record(ctx, "u")
	require.NoError(t, err)
	assert.Equal(t, []byte("measured"), again.Events[0].Data, "a returned record is a copy")
}
