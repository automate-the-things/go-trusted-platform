//go:build azurecompute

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

package azure

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	azfake "github.com/Azure/azure-sdk-for-go/sdk/azcore/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	armcompute "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6/fake"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
)

const restoredDisk = "node-01-backup-1-restore"

// GetDisk answers that no disk has the name.
func (f *fakeARM) GetDisk(context.Context, string) (*armcompute.Disk, error) {
	return nil, &azcore.ResponseError{StatusCode: http.StatusNotFound}
}

// DeleteDisk removes the disk.
func (f *fakeARM) DeleteDisk(context.Context, string) error { return nil }

const originalDisk = "/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.Compute/disks/node-01-osdisk"

// restoreARM is a fake client that holds the power state and the OS disk of one
// machine and the restored disks, and notes each call that changes one of them.
type restoreARM struct {
	*fakeARM

	power  string
	osDisk string
	disks  map[string]*armcompute.Disk
	calls  []string
	cancel context.CancelFunc // called by the step that fails

	// pending is how many looks at the machine an accepted deallocation still
	// needs. A change of the machine before that is a race.
	pending int
	races   []string

	deallocateErr, createErr, attachErr  error
	diskLookupErr, deleteErr, restartErr error
	badContexts                          []string // the clean-up steps with an ended context or no deadline
}

func newRestoreARM(power string) *restoreARM {
	c := &restoreARM{power: power, osDisk: originalDisk, disks: map[string]*armcompute.Disk{}, cancel: func() {}}
	c.fakeARM = &fakeARM{
		listSnapshots: func(context.Context) ([]*armcompute.Snapshot, error) {
			return []*armcompute.Snapshot{snapshotWithTags("node-01-backup-1", "node-01", "backup-1", 20)}, nil
		},
		getVM: func(context.Context, string) (*armcompute.VirtualMachine, error) {
			vm := managedVM("node-01")
			vm.Properties.StorageProfile.OSDisk.ManagedDisk.ID = to.Ptr(c.osDisk)
			return vm, nil
		},
		instanceView: func(context.Context, string) (*armcompute.VirtualMachineInstanceView, error) {
			if c.pending > 0 {
				if c.pending--; c.pending == 0 {
					c.power = powerStateDeallocated
				}
			}
			return powerView(c.power), nil
		},
		deallocateVM: func(context.Context, string) error {
			c.note("deallocate")
			if c.pending == 0 {
				c.power = powerStateDeallocated
			}
			return c.fail(c.deallocateErr)
		},
		createDisk: func(_ context.Context, name string, params armcompute.Disk) (*armcompute.Disk, error) {
			c.note("create")
			c.disks[name] = &armcompute.Disk{Name: to.Ptr(name), ID: to.Ptr("/disks/" + name), Tags: params.Tags}
			return c.disks[name], c.fail(c.createErr)
		},
		updateVM: func(_ context.Context, _ string, update armcompute.VirtualMachineUpdate) (*armcompute.VirtualMachine, error) {
			if c.power != powerStateDeallocated {
				return nil, errRunning
			}
			id := derefStr(update.Properties.StorageProfile.OSDisk.ManagedDisk.ID)
			if id == originalDisk {
				c.note("put back")
				c.osDisk = id
				return managedVM("node-01"), nil
			}
			c.note("attach")
			if c.attachErr == nil {
				c.osDisk = id
			}
			return managedVM("node-01"), c.fail(c.attachErr)
		},
		startVM: func(ctx context.Context, _ string) error {
			c.note("start")
			c.checkContext(ctx, "start")
			if c.restartErr != nil {
				return c.restartErr
			}
			c.power = powerStateRunning
			return nil
		},
	}
	return c
}

func (c *restoreARM) note(call string) {
	if c.pending > 0 && call != "deallocate" {
		c.races = append(c.races, call)
	}
	c.calls = append(c.calls, call)
}

func (c *restoreARM) fail(err error) error {
	if err != nil {
		c.cancel()
	}
	return err
}

func (c *restoreARM) checkContext(ctx context.Context, step string) {
	if _, bounded := ctx.Deadline(); ctx.Err() != nil || !bounded {
		c.badContexts = append(c.badContexts, step)
	}
}

func (c *restoreARM) GetDisk(ctx context.Context, name string) (*armcompute.Disk, error) {
	if c.diskLookupErr != nil {
		return nil, c.diskLookupErr
	}
	if disk, ok := c.disks[name]; ok {
		return disk, nil
	}
	return c.fakeARM.GetDisk(ctx, name)
}

func (c *restoreARM) DeleteDisk(ctx context.Context, name string) error {
	c.note("delete")
	c.checkContext(ctx, "delete")
	if c.deleteErr != nil {
		return c.deleteErr
	}
	disk, ok := c.disks[name]
	if !ok {
		return &azcore.ResponseError{StatusCode: http.StatusNotFound}
	}
	if derefStr(disk.ID) == c.osDisk {
		return errInUse
	}
	delete(c.disks, name)
	return nil
}

// restoreStepError is the failure of one step of a restore.
type restoreStepError string

func (e restoreStepError) Error() string { return string(e) }

const (
	errStep    restoreStepError = "the step failed"
	errDelete  restoreStepError = "the disk is not deleted"
	errRestart restoreStepError = "the machine does not start"
	errLookup  restoreStepError = "the disk cannot be looked up"
	errInUse   restoreStepError = "the disk is attached"
	errRunning restoreStepError = "the machine runs"
)

// TestRestoreSnapshot_FailurePutsTheMachineBack: a restore that fails leaves no
// restored disk and the machine in the power state it had.
func TestRestoreSnapshot_FailurePutsTheMachineBack(t *testing.T) {
	steps := map[string]struct {
		set       func(*restoreARM)
		diskCalls []string
	}{
		"deallocate": {func(c *restoreARM) { c.deallocateErr = errStep }, nil},
		"create":     {func(c *restoreARM) { c.createErr = errStep }, []string{"create", "delete"}},
		"attach":     {func(c *restoreARM) { c.attachErr = errStep }, []string{"create", "attach", "delete"}},
	}
	for name, step := range steps {
		for power, restarts := range map[string]bool{
			powerStateRunning:     true,
			powerStateStarting:    true,
			powerStateStopped:     false,
			powerStateDeallocated: false,
		} {
			for caller, cancelled := range map[string]bool{"caller waits": false, "caller is gone": true} {
				t.Run(name+"/"+power+"/"+caller, func(t *testing.T) {
					client := newRestoreARM(power)
					step.set(client)
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					if cancelled {
						client.cancel = cancel
					}

					err := newTestOrchestrator(t, client).RestoreSnapshot(ctx, "node-01", "backup-1")
					if !errors.Is(err, errStep) {
						t.Errorf("error = %v, want the failure of the step", err)
					}
					want := append([]string{"deallocate"}, step.diskCalls...)
					if restarts {
						want = append(want, "start")
					}
					if !slices.Equal(client.calls, want) {
						t.Errorf("calls = %v, want %v", client.calls, want)
					}
					if len(client.disks) != 0 {
						t.Errorf("disks left = %v, want none", client.disks)
					}
					if got := client.power == powerStateRunning; got != restarts {
						t.Errorf("machine runs = %v, want %v", got, restarts)
					}
					if len(client.badContexts) != 0 {
						t.Errorf("clean-up steps with an ended context or no deadline: %v", client.badContexts)
					}
				})
			}
		}
	}
}

// TestRestoreSnapshot_ReportsAFailedCleanUp: the error holds the cause and each
// clean-up step that failed, and one failed step does not stop the next.
func TestRestoreSnapshot_ReportsAFailedCleanUp(t *testing.T) {
	client := newRestoreARM(powerStateRunning)
	client.attachErr, client.deleteErr, client.restartErr = errStep, errDelete, errRestart

	err := newTestOrchestrator(t, client).RestoreSnapshot(context.Background(), "node-01", "backup-1")
	for _, want := range []error{errStep, errDelete, errRestart} {
		if !errors.Is(err, want) {
			t.Errorf("error = %v, want it to hold %q", err, want)
		}
	}
	if want := []string{"deallocate", "create", "attach", "delete", "start"}; !slices.Equal(client.calls, want) {
		t.Errorf("calls = %v, want %v", client.calls, want)
	}
}

// TestRestoreSnapshot_OverlappingRestoresKeepTheirDisks: a restore that fails
// deletes its own disk only, also when another restore of the same snapshot
// made one in the meantime and the machine has that one.
func TestRestoreSnapshot_OverlappingRestoresKeepTheirDisks(t *testing.T) {
	client := newRestoreARM(powerStateRunning)
	o := newTestOrchestrator(t, client)
	create := client.createDisk
	first := true
	client.createDisk = func(ctx context.Context, name string, params armcompute.Disk) (*armcompute.Disk, error) {
		disk, err := create(ctx, name, params)
		if !first {
			return disk, err
		}
		first = false
		if err := o.RestoreSnapshot(ctx, "node-01", "backup-1"); err != nil {
			t.Errorf("the second restore: %v", err)
		}
		return disk, errStep
	}

	if err := o.RestoreSnapshot(context.Background(), "node-01", "backup-1"); !errors.Is(err, errStep) {
		t.Errorf("error = %v, want the failure of the step", err)
	}
	if len(client.disks) != 1 {
		t.Fatalf("disks = %v, want the disk of the second restore only", client.disks)
	}
	for _, disk := range client.disks {
		if derefStr(disk.ID) != client.osDisk {
			t.Errorf("the machine has disk %s, and %s is left", client.osDisk, derefStr(disk.ID))
		}
	}
	if client.power != powerStateRunning {
		t.Errorf("power state = %q, want running", client.power)
	}
}

// TestRestoreSnapshot_KeepsADiskItDidNotMake: a disk with the name but without
// the tag of this restore is not deleted.
func TestRestoreSnapshot_KeepsADiskItDidNotMake(t *testing.T) {
	client := newRestoreARM(powerStateRunning)
	client.createDisk = func(_ context.Context, name string, _ armcompute.Disk) (*armcompute.Disk, error) {
		client.disks[name] = &armcompute.Disk{Name: to.Ptr(name), Tags: map[string]*string{restoreTagKey: to.Ptr("another")}}
		return nil, errStep
	}

	err := newTestOrchestrator(t, client).RestoreSnapshot(context.Background(), "node-01", "backup-1")
	var kept *compute.MessageError
	if !errors.Is(err, errStep) || !errors.As(err, &kept) {
		t.Errorf("error = %v, want the failure of the step and the disk that is kept", err)
	}
	if len(client.disks) != 1 || slices.Contains(client.calls, "delete") {
		t.Errorf("disks = %v after %v, want the disk kept", client.disks, client.calls)
	}
}

// TestRestoreSnapshot_FailedStartPutsTheDiskBack: when the last start fails or
// its caller is gone, the machine gets its original disk back and runs again.
func TestRestoreSnapshot_FailedStartPutsTheDiskBack(t *testing.T) {
	for name, tc := range map[string]struct {
		cancelled bool // the caller is gone right after the swap
		started   bool // Azure starts the machine in spite of the error
		want      []string
	}{
		"start fails":              {false, false, []string{"deallocate", "create", "attach", "start", "deallocate", "put back", "delete", "start"}},
		"start fails but runs":     {false, true, []string{"deallocate", "create", "attach", "start", "deallocate", "put back", "delete", "start"}},
		"cancelled after the swap": {true, false, []string{"deallocate", "create", "attach", "deallocate", "put back", "delete", "start"}},
	} {
		t.Run(name, func(t *testing.T) {
			client := newRestoreARM(powerStateRunning)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			wantErr := error(errStep)
			if tc.cancelled {
				wantErr = context.Canceled
				swap := client.updateVM
				client.updateVM = func(ctx context.Context, id string, update armcompute.VirtualMachineUpdate) (*armcompute.VirtualMachine, error) {
					vm, err := swap(ctx, id, update)
					cancel()
					return vm, err
				}
			}
			start, first := client.startVM, true
			client.startVM = func(ctx context.Context, id string) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if first && !tc.cancelled {
					first = false
					client.note("start")
					if tc.started {
						client.power = powerStateRunning
					}
					return errStep
				}
				return start(ctx, id)
			}

			err := newTestOrchestrator(t, client).RestoreSnapshot(ctx, "node-01", "backup-1")
			if !errors.Is(err, wantErr) {
				t.Errorf("error = %v, want %v", err, wantErr)
			}
			if !slices.Equal(client.calls, tc.want) {
				t.Errorf("calls = %v, want %v", client.calls, tc.want)
			}
			if client.osDisk != originalDisk || len(client.disks) != 0 || client.power != powerStateRunning {
				t.Errorf("disk %s, restored disks %v, power state %q, want the machine as it was", client.osDisk, client.disks, client.power)
			}
			if len(client.badContexts) != 0 {
				t.Errorf("clean-up steps with an ended context or no deadline: %v", client.badContexts)
			}
		})
	}
}

// TestRestoreSnapshot_WaitsForAPendingDeallocation: a caller that leaves while
// Azure still deallocates gets its machine started only after that has ended.
func TestRestoreSnapshot_WaitsForAPendingDeallocation(t *testing.T) {
	newPending := func(t *testing.T, looks int) (*restoreARM, context.Context) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		client := newRestoreARM(powerStateRunning)
		client.deallocateVM = func(ctx context.Context, _ string) error {
			client.power, client.pending = powerStateDeallocating, looks
			client.note("deallocate")
			cancel()
			return ctx.Err()
		}
		return client, ctx
	}

	t.Run("it ends", func(t *testing.T) {
		client, ctx := newPending(t, 5)
		err := newTestOrchestrator(t, client).RestoreSnapshot(ctx, "node-01", "backup-1")
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want the cancellation", err)
		}
		if want := []string{"deallocate", "start"}; !slices.Equal(client.calls, want) || len(client.races) != 0 {
			t.Errorf("calls = %v, want %v; during the deallocation: %v", client.calls, want, client.races)
		}
		if client.power != powerStateRunning {
			t.Errorf("power state = %q, want running", client.power)
		}
	})
	t.Run("it does not end", func(t *testing.T) {
		client, ctx := newPending(t, 1<<30)
		o := newTestOrchestrator(t, client)
		o.pollTimeout = 20 * time.Millisecond
		err := o.RestoreSnapshot(ctx, "node-01", "backup-1")
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrWaitTimeout) {
			t.Errorf("error = %v, want the cancellation and the wait that ended", err)
		}
		if want := []string{"deallocate"}; !slices.Equal(client.calls, want) {
			t.Errorf("calls = %v, want %v", client.calls, want)
		}
	})
}

// TestVMIsSettled: a machine is settled in a lasting power state with no
// operation in progress.
func TestVMIsSettled(t *testing.T) {
	updating := powerView(powerStateRunning)
	updating.Statuses[0].Code = to.Ptr("ProvisioningState/updating")
	for name, tc := range map[string]struct {
		view *armcompute.VirtualMachineInstanceView
		want bool
	}{
		"running":      {powerView(powerStateRunning), true},
		"stopped":      {powerView(powerStateStopped), true},
		"deallocated":  {powerView(powerStateDeallocated), true},
		"deallocating": {powerView(powerStateDeallocating), false},
		"starting":     {powerView(powerStateStarting), false},
		"updating":     {updating, false},
		"no power":     {&armcompute.VirtualMachineInstanceView{}, false},
		"no view":      {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := vmIsSettled(tc.view); got != tc.want {
				t.Errorf("vmIsSettled = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRestoreDiskName: the name fits Azure's limit and keeps the attempt.
func TestRestoreDiskName(t *testing.T) {
	if got := restoreDiskName("node-01-backup-1", "a1"); got != "node-01-backup-1-restore-a1" {
		t.Errorf("name = %q", got)
	}
	got := restoreDiskName(strings.Repeat("n", 80), "a1")
	if len(got) != 80 || !strings.HasSuffix(got, "-restore-a1") {
		t.Errorf("name = %q with %d characters, want 80 and the attempt at the end", got, len(got))
	}
}

// TestDiskIsMissing: only the status code of an Azure answer says that a disk
// is missing.
func TestDiskIsMissing(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"not found":             {&azcore.ResponseError{StatusCode: http.StatusNotFound}, true},
		"forbidden":             {&azcore.ResponseError{StatusCode: http.StatusForbidden}, false},
		"a text that holds 404": {restoreStepError("request 404a failed"), false},
		"no error":              {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := diskIsMissing(tc.err); got != tc.want {
				t.Errorf("diskIsMissing(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestRestoreSnapshot_LooksBeforeItStopsTheMachine: a restore that cannot find
// out what it would have to put back does not touch the machine.
func TestRestoreSnapshot_LooksBeforeItStopsTheMachine(t *testing.T) {
	for name, view := range map[string]*armcompute.VirtualMachineInstanceView{
		"no power state": {Statuses: []*armcompute.InstanceViewStatus{{Code: to.Ptr("ProvisioningState/succeeded")}}},
		"unknown":        powerView("unknown"),
	} {
		t.Run(name, func(t *testing.T) {
			client := newRestoreARM(powerStateRunning)
			client.instanceView = func(context.Context, string) (*armcompute.VirtualMachineInstanceView, error) { return view, nil }
			err := newTestOrchestrator(t, client).RestoreSnapshot(context.Background(), "node-01", "backup-1")
			if !errors.Is(err, compute.ErrInvalidState) || len(client.calls) != 0 {
				t.Errorf("error = %v after %v, want ErrInvalidState and no call", err, client.calls)
			}
		})
	}
	t.Run("the original disk cannot be read", func(t *testing.T) {
		client := newRestoreARM(powerStateRunning)
		client.getVM = func(context.Context, string) (*armcompute.VirtualMachine, error) { return nil, errLookup }
		err := newTestOrchestrator(t, client).RestoreSnapshot(context.Background(), "node-01", "backup-1")
		if !errors.Is(err, errLookup) || len(client.calls) != 0 {
			t.Errorf("error = %v after %v, want the look-up failure and no call", err, client.calls)
		}
	})
	t.Run("the power state cannot be read", func(t *testing.T) {
		client := newRestoreARM(powerStateRunning)
		client.instanceView = func(context.Context, string) (*armcompute.VirtualMachineInstanceView, error) { return nil, errLookup }
		err := newTestOrchestrator(t, client).RestoreSnapshot(context.Background(), "node-01", "backup-1")
		if !errors.Is(err, errLookup) || len(client.calls) != 0 {
			t.Errorf("error = %v after %v, want the look-up failure and no call", err, client.calls)
		}
	})
	t.Run("the client deletes no disks", func(t *testing.T) {
		client := newRestoreARM(powerStateRunning)
		err := newTestOrchestrator(t, struct{ vmAPI }{client}).RestoreSnapshot(context.Background(), "node-01", "backup-1")
		if !errors.Is(err, ErrCapabilityNotSupported) || len(client.calls) != 0 {
			t.Errorf("error = %v after %v, want ErrCapabilityNotSupported and no call", err, client.calls)
		}
	})
}

// diskServer gives clients whose managed disks are the names in disks.
func diskServer(t *testing.T, disks map[string]bool) *armClients {
	t.Helper()
	server := fake.DisksServer{
		Get: func(_ context.Context, group, name string, _ *armcompute.DisksClientGetOptions) (resp azfake.Responder[armcompute.DisksClientGetResponse], errResp azfake.ErrorResponder) {
			if group != "rg-1" || !disks[name] {
				errResp.SetResponseError(http.StatusNotFound, "ResourceNotFound")
				return resp, errResp
			}
			resp.SetResponse(http.StatusOK, armcompute.DisksClientGetResponse{Disk: armcompute.Disk{Name: to.Ptr(name)}}, nil)
			return resp, errResp
		},
		BeginDelete: func(_ context.Context, group, name string, _ *armcompute.DisksClientBeginDeleteOptions) (resp azfake.PollerResponder[armcompute.DisksClientDeleteResponse], errResp azfake.ErrorResponder) {
			if group != "rg-1" || !disks[name] {
				errResp.SetResponseError(http.StatusConflict, "OperationNotAllowed")
				return resp, errResp
			}
			delete(disks, name)
			resp.SetTerminalResponse(http.StatusOK, armcompute.DisksClientDeleteResponse{}, nil)
			return resp, errResp
		},
	}
	client, err := armcompute.NewDisksClient("sub-1", &azfake.TokenCredential{}, &arm.ClientOptions{
		ClientOptions: policy.ClientOptions{Transport: fake.NewDisksServerTransport(&server)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &armClients{resourceGroup: "rg-1", disks: client}
}

// TestARMClients_RestoreDisk looks a disk up, deletes it and looks it up again
// against the SDK's disk service.
func TestARMClients_RestoreDisk(t *testing.T) {
	client := diskServer(t, map[string]bool{restoredDisk: true})
	disk, err := client.GetDisk(t.Context(), restoredDisk)
	if err != nil || derefStr(disk.Name) != restoredDisk {
		t.Fatalf("GetDisk = %v, %v", disk, err)
	}
	if err := client.DeleteDisk(t.Context(), restoredDisk); err != nil {
		t.Fatalf("DeleteDisk: %v", err)
	}
	if _, err := client.GetDisk(t.Context(), restoredDisk); !diskIsMissing(err) {
		t.Errorf("GetDisk after the deletion = %v, want a missing disk", err)
	}
	var refused *azcore.ResponseError
	if err := client.DeleteDisk(t.Context(), restoredDisk); !errors.As(err, &refused) || refused.StatusCode != http.StatusConflict {
		t.Errorf("DeleteDisk = %v, want the refusal of the service", err)
	}
}
