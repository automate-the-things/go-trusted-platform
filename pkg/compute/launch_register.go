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
	"slices"
	"strings"
	"sync"
)

// LaunchEventGPUInventory is the launch event that measures a unit's GPU
// firmware inventory.
const LaunchEventGPUInventory = "gpu-inventory"

// LaunchEvent is one measurement in a unit's launch register.
type LaunchEvent struct {
	// Type names what was measured (LaunchEventGPUInventory).
	Type string `json:"type" yaml:"type"`

	// Digest is the hex SHA-256 of Data: the value the register is
	// extended with.
	Digest string `json:"digest" yaml:"digest"`

	// Data is the canonical encoding of what was measured, so a verifier
	// can recompute Digest and read the measured values.
	Data []byte `json:"data" yaml:"data"`
}

// LaunchRecord is a unit's launch register: the events measured at its
// launch, in order, and the value they extend the register to.
type LaunchRecord struct {
	UnitID string        `json:"unit_id" yaml:"unit_id"`
	Events []LaunchEvent `json:"events" yaml:"events"`

	// Value is the hex register value: 32 zero bytes extended with each
	// event's digest in order, v = SHA-256(v || digest).
	Value string `json:"value" yaml:"value"`
}

// launchRegisterBackend is the internal seam a unit's launch measurements
// are recorded through. Extend records an event for a unit, Record returns
// the unit's launch record, and Release drops it when the unit is deleted.
// It is not part of the compute API: the orchestrator records into its own
// in-memory register, and only package tests replace it.
type launchRegisterBackend interface {
	Extend(ctx context.Context, unitID string, event LaunchEvent) error
	Record(ctx context.Context, unitID string) (*LaunchRecord, error)
	Release(ctx context.Context, unitID string) error
}

// LaunchRecord returns a unit's launch record: the measurements recorded
// at its launch (its GPU inventory, when it has GPUs).
func (o *QEMUOrchestrator) LaunchRecord(ctx context.Context, instanceID string) (*LaunchRecord, error) {
	if instanceID == "" {
		return nil, ErrInvalidInstanceID
	}
	// The read lock is held through the backend read: Delete releases the
	// record under the write lock, so the caller gets either the unit's
	// measured record or ErrInstanceNotFound, never a released one.
	o.mu.RLock()
	defer o.mu.RUnlock()
	if _, exists := o.instances[instanceID]; !exists {
		return nil, ErrInstanceNotFound
	}
	return o.launchRegister.Record(ctx, instanceID)
}

// gpuInventoryEvent returns the launch event of a unit's GPU inventory:
// the inventories in PCI address order, canonically encoded. The report
// is not part of it: the register holds what the host measured.
func gpuInventoryEvent(gpus []AssignedGPU) (LaunchEvent, error) {
	inventories := make([]GPUInventory, 0, len(gpus))
	for _, g := range gpus {
		inventories = append(inventories, g.Inventory)
	}
	slices.SortFunc(inventories, func(a, b GPUInventory) int { return strings.Compare(a.Address, b.Address) })
	data, err := json.Marshal(inventories)
	if err != nil {
		return LaunchEvent{}, &WrappedError{Msg: "failed to encode the GPU inventory", Err: err}
	}
	sum := sha256.Sum256(data)
	return LaunchEvent{Type: LaunchEventGPUInventory, Digest: hex.EncodeToString(sum[:]), Data: data}, nil
}

// memoryLaunchRegister is the orchestrator's own launch register, held in
// memory for the life of the orchestrator.
type memoryLaunchRegister struct {
	mu      sync.Mutex
	records map[string]*LaunchRecord
}

func newMemoryLaunchRegister() *memoryLaunchRegister {
	return &memoryLaunchRegister{records: make(map[string]*LaunchRecord)}
}

func (r *memoryLaunchRegister) Extend(_ context.Context, unitID string, event LaunchEvent) error {
	digest, err := hex.DecodeString(event.Digest)
	if err != nil || len(digest) != sha256.Size {
		return &MessageError{Msg: "launch event " + event.Type + " has no SHA-256 digest"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[unitID]
	if !ok {
		rec = &LaunchRecord{UnitID: unitID, Value: hex.EncodeToString(make([]byte, sha256.Size))}
		r.records[unitID] = rec
	}
	value, _ := hex.DecodeString(rec.Value)
	sum := sha256.Sum256(append(value, digest...))
	event.Data = slices.Clone(event.Data)
	rec.Events = append(rec.Events, event)
	rec.Value = hex.EncodeToString(sum[:])
	return nil
}

func (r *memoryLaunchRegister) Record(_ context.Context, unitID string) (*LaunchRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[unitID]
	if !ok {
		return &LaunchRecord{UnitID: unitID, Events: []LaunchEvent{}, Value: hex.EncodeToString(make([]byte, sha256.Size))}, nil
	}
	out := *rec
	out.Events = make([]LaunchEvent, len(rec.Events))
	for i, e := range rec.Events {
		e.Data = slices.Clone(e.Data)
		out.Events[i] = e
	}
	return &out, nil
}

func (r *memoryLaunchRegister) Release(_ context.Context, unitID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.records, unitID)
	return nil
}
