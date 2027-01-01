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
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	azfake "github.com/Azure/azure-sdk-for-go/sdk/azcore/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	armcompute "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6/fake"
)

const restoredDisk = "node-01-backup-1-restore"

// GetDisk answers that no disk has the name.
func (f *fakeARM) GetDisk(context.Context, string) (*armcompute.Disk, error) {
	return nil, &azcore.ResponseError{StatusCode: http.StatusNotFound}
}

// DeleteDisk removes the disk.
func (f *fakeARM) DeleteDisk(context.Context, string) error { return nil }

// restoreARM is a fake client that holds the power state of one machine and
// its restored disk, and notes each call that changes one of them.
type restoreARM struct {
	*fakeARM

	power  string
	disks  []string
	calls  []string
	cancel context.CancelFunc // called by the step that fails

	deallocateErr, createErr, attachErr  error
	diskLookupErr, deleteErr, restartErr error
	badContexts                          []string // the clean-up steps with an ended context or no deadline
}

func newRestoreARM(power string) *restoreARM {
	c := &restoreARM{power: power, cancel: func() {}}
	c.fakeARM = &fakeARM{
		listSnapshots: func(context.Context) ([]*armcompute.Snapshot, error) {
			return []*armcompute.Snapshot{snapshotWithTags("node-01-backup-1", "node-01", "backup-1", 20)}, nil
		},
		getVM: func(context.Context, string) (*armcompute.VirtualMachine, error) { return managedVM("node-01"), nil },
		instanceView: func(context.Context, string) (*armcompute.VirtualMachineInstanceView, error) {
			return powerView(c.power), nil
		},
		deallocateVM: func(context.Context, string) error {
			c.calls = append(c.calls, "deallocate")
			c.power = powerStateDeallocated
			return c.fail(c.deallocateErr)
		},
		createDisk: func(_ context.Context, name string, _ armcompute.Disk) (*armcompute.Disk, error) {
			c.calls = append(c.calls, "create")
			if !slices.Contains(c.disks, name) {
				c.disks = append(c.disks, name)
			}
			return &armcompute.Disk{Name: to.Ptr(name), ID: to.Ptr("/disks/" + name)}, c.fail(c.createErr)
		},
		updateVM: func(context.Context, string, armcompute.VirtualMachineUpdate) (*armcompute.VirtualMachine, error) {
			c.calls = append(c.calls, "attach")
			return managedVM("node-01"), c.fail(c.attachErr)
		},
		startVM: func(ctx context.Context, _ string) error {
			c.calls = append(c.calls, "start")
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
	if !slices.Contains(c.disks, name) {
		return c.fakeARM.GetDisk(ctx, name)
	}
	return &armcompute.Disk{Name: to.Ptr(name)}, nil
}

func (c *restoreARM) DeleteDisk(ctx context.Context, name string) error {
	c.calls = append(c.calls, "delete")
	c.checkContext(ctx, "delete")
	if c.deleteErr != nil {
		return c.deleteErr
	}
	i := slices.Index(c.disks, name)
	if i < 0 {
		return &azcore.ResponseError{StatusCode: http.StatusNotFound}
	}
	c.disks = slices.Delete(c.disks, i, i+1)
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

// TestRestoreSnapshot_KeepsADiskOfAnEarlierRestore: a disk that had the name
// before the restore can hold the data of the machine and is not deleted.
func TestRestoreSnapshot_KeepsADiskOfAnEarlierRestore(t *testing.T) {
	client := newRestoreARM(powerStateRunning)
	client.disks = []string{restoredDisk}
	client.attachErr = errStep

	err := newTestOrchestrator(t, client).RestoreSnapshot(context.Background(), "node-01", "backup-1")
	if !errors.Is(err, errStep) {
		t.Errorf("error = %v, want the failure of the step", err)
	}
	if !slices.Equal(client.disks, []string{restoredDisk}) || slices.Contains(client.calls, "delete") {
		t.Errorf("disks = %v after %v, want the earlier disk kept", client.disks, client.calls)
	}
	if client.power != powerStateRunning {
		t.Errorf("power state = %q, want the machine started again", client.power)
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
	t.Run("the disk cannot be looked up", func(t *testing.T) {
		client := newRestoreARM(powerStateRunning)
		client.diskLookupErr = errLookup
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
