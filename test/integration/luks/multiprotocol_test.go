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

//go:build integration

// Package luks provides multi-protocol integration tests for the platformd
// LUKS2 volume service. Every key-slot operation runs against a loopback LUKS2
// volume and must answer with a real result on every transport, so the suite
// requires root, cryptsetup and loop devices and fails without them.
//
// Run via (in the devcontainer, as root):
//
//	make integration-test-luks
package luks

import (
	"context"
	"slices"
	"testing"
	"time"

	lukssdk "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/luks"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// TestLUKSMultiProtocol runs the LUKS scenario against every transport.
func TestLUKSMultiProtocol(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)

	adapters := []LUKSCommands{
		NewCLIAdapter(),
		NewRESTAdapter(),
		NewGRPCAdapter(),
		NewQUICAdapter(),
		NewMCPAdapter(),
		NewUnixAdapter(),
	}

	gate := helpers.NewAdapterGate(t, "luks", helpers.AdapterNames(adapters)...)
	for _, adapter := range adapters {
		adapter := adapter
		t.Run(adapter.Name(), func(t *testing.T) {
			gate.RequireSetup(t, adapter.Name(), adapter.Setup(ctx))
			t.Cleanup(func() {
				if err := adapter.Teardown(); err != nil {
					t.Logf("Warning: teardown error for %s: %v", adapter.Name(), err)
				}
			})
			runLUKSScenario(t, ctx, adapter, newScenarioLoop(t, ctx))
		})
	}
}

// newScenarioLoop provisions a fresh loopback LUKS2 volume for one adapter's
// scenario. Each transport gets its own volume, or the first one's mutations
// would leave the next one a removed slot and a changed passphrase. A host
// that cannot create the volume fails the test: without it no key-slot
// operation can answer.
func newScenarioLoop(t *testing.T, ctx context.Context) *LoopDevice {
	t.Helper()
	loop, err := NewLoopDevice(ctx)
	if err != nil {
		t.Fatalf("loopback LUKS2 volume: %v", err)
	}
	t.Cleanup(func() { loop.Cleanup(context.Background()) })
	return loop
}

// slotIDs reads the volume's active keyslot numbers back through cmd, in
// ascending order.
func slotIDs(t *testing.T, ctx context.Context, cmd LUKSCommands, device string) []int32 {
	t.Helper()
	resp, err := cmd.ListSlots(ctx, &lukssdk.ListSlotsRequest{Device: device})
	if err != nil {
		t.Fatalf("ListSlots: %v", err)
	}
	return sortedSlotIDs(resp.Slots)
}

// sortedSlotIDs returns the numbers of slots in ascending order.
func sortedSlotIDs(slots []lukssdk.Keyslot) []int32 {
	ids := make([]int32, 0, len(slots))
	for _, slot := range slots {
		ids = append(ids, slot.Slot)
	}
	slices.Sort(ids)
	return ids
}

// requireSlotAdded fails unless the volume holds the keyslots in before plus
// added, and nothing else.
func requireSlotAdded(t *testing.T, ctx context.Context, cmd LUKSCommands, device string, before []int32, added int32) {
	t.Helper()
	if slices.Contains(before, added) {
		t.Fatalf("reported new slot %d was already active in %v", added, before)
	}
	want := append(slices.Clone(before), added)
	slices.Sort(want)
	if got := slotIDs(t, ctx, cmd, device); !slices.Equal(got, want) {
		t.Fatalf("keyslots after the enrolment = %v, want %v", got, want)
	}
}

// requireSlots fails unless the volume holds exactly the keyslots in want.
func requireSlots(t *testing.T, ctx context.Context, cmd LUKSCommands, device string, want []int32) {
	t.Helper()
	if got := slotIDs(t, ctx, cmd, device); !slices.Equal(got, want) {
		t.Fatalf("keyslots = %v, want %v", got, want)
	}
}

// runLUKSScenario runs every key-slot operation against loop through cmd.
// Each one must answer with a real result, and the keyslots are read back
// after each change. Only the enrolments that need hardware may be refused
// instead, with the refusals isFIDO2HardwareRefusal and isTPMHardwareRefusal
// name.
func runLUKSScenario(t *testing.T, ctx context.Context, cmd LUKSCommands, loop *LoopDevice) {
	t.Helper()

	const (
		addedPassphrase   = "multiprotocol-test-pp"
		changedPassphrase = "multiprotocol-change-pp"
	)
	device := loop.DevicePath
	// addedSlot is the keyslot EnrollPassphrase wrote, for RemoveKey.
	addedSlot := int32(-1)

	t.Run("Status", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		status, err := cmd.Status(cctx, &lukssdk.StatusRequest{Device: device})
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if status.Device != device || !status.IsLUKS || status.Version != 2 || status.UUID == "" {
			t.Errorf("Status = %+v, want LUKS2 volume %s with a UUID", status, device)
		}
		if !slices.Equal(status.ActiveSlots, []int32{0}) {
			t.Errorf("Status active slots = %v, want [0]", status.ActiveSlots)
		}
	})

	t.Run("ListSlots", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		requireSlots(t, cctx, cmd, device, []int32{0})
	})

	t.Run("Info", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		info, err := cmd.Info(cctx, &lukssdk.InfoRequest{Device: device})
		if err != nil {
			t.Fatalf("Info: %v", err)
		}
		if info.Device != device || info.Version != 2 || info.UUID == "" || info.KeySize == 0 {
			t.Errorf("Info = %+v, want LUKS2 volume %s with a UUID and a key size", info, device)
		}
		if got := sortedSlotIDs(info.Slots); !slices.Equal(got, []int32{0}) {
			t.Errorf("Info slots = %v, want [0]", got)
		}
	})

	t.Run("EnrollPassphrase", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		before := slotIDs(t, cctx, cmd, device)
		resp, err := cmd.EnrollPassphrase(cctx, &lukssdk.EnrollPassphraseRequest{
			Device:             device,
			ExistingPassphrase: loop.InitialPassphrase,
			NewPassphrase:      addedPassphrase,
		})
		if err != nil {
			t.Fatalf("EnrollPassphrase: %v", err)
		}
		requireSlotAdded(t, cctx, cmd, device, before, resp.Slot)
		addedSlot = resp.Slot
		if err := loop.TestPassphrase(cctx, resp.Slot, addedPassphrase); err != nil {
			t.Errorf("the enrolled passphrase does not open slot %d: %v", resp.Slot, err)
		}
	})

	t.Run("EnrollRecovery", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		before := slotIDs(t, cctx, cmd, device)
		resp, err := cmd.EnrollRecovery(cctx, &lukssdk.EnrollRecoveryRequest{
			Device:             device,
			ExistingPassphrase: loop.InitialPassphrase,
		})
		if err != nil {
			t.Fatalf("EnrollRecovery: %v", err)
		}
		if resp.RecoveryKey == "" {
			t.Error("EnrollRecovery answered no recovery key")
		}
		requireSlotAdded(t, cctx, cmd, device, before, resp.Slot)
		// The key is typed as it was handed out, so its text must open the slot.
		if err := loop.TestPassphrase(cctx, resp.Slot, resp.RecoveryKey); err != nil {
			t.Errorf("the recovery key does not open slot %d: %v", resp.Slot, err)
		}
	})

	// A PIN-required FIDO2 keyslot is refused on every transport until the
	// SDK ships a PIN-capable handler (#584), and nothing is written.
	t.Run("EnrollFIDO2RequirePIN", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		before := slotIDs(t, cctx, cmd, device)
		_, err := cmd.EnrollFIDO2(cctx, &lukssdk.EnrollFIDO2Request{
			Device:             device,
			ExistingPassphrase: loop.InitialPassphrase,
			CredentialID:       "multiprotocol-cred",
			RequirePIN:         true,
		})
		if err == nil {
			t.Fatal("EnrollFIDO2 with RequirePIN succeeded; want the PIN refusal")
		}
		if !isPINRefusal(err) {
			t.Fatalf("unexpected EnrollFIDO2 error: %v", err)
		}
		requireSlots(t, cctx, cmd, device, before)
	})

	t.Run("EnrollFIDO2", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		before := slotIDs(t, cctx, cmd, device)
		credentialID, issued := fido2Credential()
		resp, err := cmd.EnrollFIDO2(cctx, &lukssdk.EnrollFIDO2Request{
			Device:             device,
			ExistingPassphrase: loop.InitialPassphrase,
			CredentialID:       credentialID,
		})
		if checkErr := checkFIDO2Enrolment(issued, err); checkErr != nil {
			t.Fatalf("EnrollFIDO2: %v", checkErr)
		}
		if err != nil {
			t.Logf("EnrollFIDO2 refused: %v", err)
			requireSlots(t, cctx, cmd, device, before)
			return
		}
		requireSlotAdded(t, cctx, cmd, device, before, resp.Slot)
	})

	t.Run("EnrollTPM", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		before := slotIDs(t, cctx, cmd, device)
		resp, err := cmd.EnrollTPM(cctx, &lukssdk.EnrollTPMRequest{
			Device:             device,
			ExistingPassphrase: loop.InitialPassphrase,
			PCRs:               []int32{7},
		})
		if err != nil {
			if !isTPMHardwareRefusal(err) {
				t.Fatalf("EnrollTPM: %v", err)
			}
			t.Logf("EnrollTPM refused: %v", err)
			requireSlots(t, cctx, cmd, device, before)
			return
		}
		requireSlotAdded(t, cctx, cmd, device, before, resp.Slot)
	})

	t.Run("TestUnlock", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		resp, err := cmd.TestUnlock(cctx, &lukssdk.TestUnlockRequest{Device: device, Slot: 0})
		if err != nil {
			t.Fatalf("TestUnlock: %v", err)
		}
		if !resp.Unlocked {
			t.Error("TestUnlock of slot 0 = false, want true")
		}
	})

	t.Run("RemoveKey", func(t *testing.T) {
		if addedSlot < 0 {
			t.Fatal("EnrollPassphrase added no keyslot to remove")
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		before := slotIDs(t, cctx, cmd, device)
		resp, err := cmd.RemoveKey(cctx, &lukssdk.RemoveKeyRequest{Device: device, Slot: addedSlot, Confirm: true})
		if err != nil {
			t.Fatalf("RemoveKey: %v", err)
		}
		if !resp.Removed {
			t.Errorf("RemoveKey of slot %d answered removed = false", addedSlot)
		}
		want := slices.DeleteFunc(slices.Clone(before), func(id int32) bool { return id == addedSlot })
		if len(want) != len(before)-1 {
			t.Fatalf("slot %d was not active before RemoveKey: %v", addedSlot, before)
		}
		requireSlots(t, cctx, cmd, device, want)
	})

	t.Run("ChangePassphrase", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		before := slotIDs(t, cctx, cmd, device)
		resp, err := cmd.ChangePassphrase(cctx, &lukssdk.ChangePassphraseRequest{
			Device: device, Slot: 0,
			OldPassphrase: loop.InitialPassphrase,
			NewPassphrase: changedPassphrase,
		})
		if err != nil {
			t.Fatalf("ChangePassphrase: %v", err)
		}
		if !resp.Changed {
			t.Error("ChangePassphrase answered changed = false")
		}
		requireSlots(t, cctx, cmd, device, before)

		// The probes have their own deadlines, so the time the rotation took
		// cannot end them.
		newCtx, newCancel := context.WithTimeout(ctx, 30*time.Second)
		defer newCancel()
		if err := loop.TestPassphrase(newCtx, 0, changedPassphrase); err != nil {
			t.Errorf("the new passphrase does not open slot 0: %v", err)
		}
		oldCtx, oldCancel := context.WithTimeout(ctx, 30*time.Second)
		defer oldCancel()
		if err := loop.TestPassphrase(oldCtx, 0, loop.InitialPassphrase); err == nil {
			t.Error("the old passphrase still opens slot 0")
		} else if !isBadPassphrase(err) {
			t.Errorf("the old passphrase could not be tried on slot 0: %v", err)
		}
	})
}
