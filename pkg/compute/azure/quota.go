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
	"math"
	"strconv"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	armcompute "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
)

// imageDisks are the sizes (GB) of the disks a VM of an image starts with. A
// size of zero was not reported.
type imageDisks struct {
	osGB   int32
	dataGB map[int32]int32 // by logical unit number
}

// bindQuota makes every create reserve through guard.
func (o *AzureOrchestrator) bindQuota(guard *computequota.Guard) {
	guard.Bind(computequota.Resources{Scope: o.scopeOfQuota, Exists: o.holdsQuota})
	o.quotaGuard = guard
}

// scopeOfQuota names the resource group the VMs live in.
func (o *AzureOrchestrator) scopeOfQuota(context.Context) (string, error) {
	return "azure:" + o.azure.SubscriptionID + "/" + o.azure.ResourceGroup, nil
}

// generationOf is the unique ID Azure gives a VM. A later VM of the same name
// has another one.
func generationOf(azVM *armcompute.VirtualMachine) string {
	if azVM == nil || azVM.Properties == nil {
		return ""
	}
	return derefStr(azVM.Properties.VMID)
}

// removeGeneration deletes the VM with the name if it still is the observed
// generation, and reports whether that generation is gone. Azure deletes by name
// only and takes no condition, so the caller holds the lease of the delete: no
// other delete then frees the name between the look and the request.
func (o *AzureOrchestrator) removeGeneration(ctx context.Context, name, generation string) (gone bool, err error) {
	if generation == "" {
		return false, errIDNotReported
	}
	azVM, err := o.describeVM(ctx, name)
	if errors.Is(err, compute.ErrInstanceNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if generationOf(azVM) != generation {
		return true, nil
	}
	if err := o.client.DeleteVM(ctx, name); err != nil {
		return false, &APIError{Op: "DeleteVM", Err: err}
	}
	return true, nil
}

// holdsQuota reports whether the VM exists and carries the quota reference.
func (o *AzureOrchestrator) holdsQuota(ctx context.Context, name, ref string) (bool, error) {
	azVM, err := o.describeVM(ctx, name)
	if errors.Is(err, compute.ErrInstanceNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return tagValue(azVM.Tags, quotaTagKey) == ref, nil
}

// reserveQuota reserves what a VM of the configured size and image takes from
// the quota of the caller's tenant, and returns the disks it counted.
func (o *AzureOrchestrator) reserveQuota(ctx context.Context, name string) (*computequota.Hold, imageDisks, error) {
	if o.quotaGuard == nil {
		return nil, imageDisks{}, nil
	}
	cpus, memoryMB, err := o.machineSize(ctx)
	if err != nil {
		return nil, imageDisks{}, computequota.ErrAmountUnknown{What: "vCPUs and memory of VM size " + o.azure.VMSize, Err: err}
	}
	disks, err := o.client.ImageDisks(ctx, o.azure.Location, o.imageReference())
	if err != nil {
		return nil, imageDisks{}, computequota.ErrAmountUnknown{What: "disk of image " + o.azure.ImageReference, Err: err}
	}
	total := int(disks.osGB)
	unknown := disks.osGB <= 0
	for _, size := range disks.dataGB {
		unknown = unknown || size <= 0
		total += int(size)
	}
	if unknown {
		return nil, imageDisks{}, computequota.ErrAmountUnknown{What: "disk of image " + o.azure.ImageReference, Err: errSizeNotReported}
	}
	hold, err := o.quotaGuard.Reserve(ctx, computequota.KindVM, name, cpus, memoryMB, total)
	return hold, disks, err
}

// machineSize is the vCPUs and memory (MB) of the configured VM size.
func (o *AzureOrchestrator) machineSize(ctx context.Context) (cpus, memoryMB int, err error) {
	skus, err := o.client.ListSKUs(ctx, o.azure.Location)
	if err != nil {
		return 0, 0, &APIError{Op: "ListSKUs", Err: err}
	}
	for _, sku := range skus {
		if sku == nil || derefStr(sku.ResourceType) != "virtualMachines" || !strings.EqualFold(derefStr(sku.Name), o.azure.VMSize) {
			continue
		}
		for _, capability := range sku.Capabilities {
			if capability == nil {
				continue
			}
			value, err := strconv.ParseFloat(derefStr(capability.Value), 64)
			if err != nil || value <= 0 || value > math.MaxInt32 {
				continue
			}
			switch derefStr(capability.Name) {
			case "vCPUs":
				cpus = int(math.Ceil(value))
			case "MemoryGB":
				memoryMB = int(math.Ceil(value * 1024))
			}
		}
		if cpus > 0 && memoryMB > 0 {
			return cpus, memoryMB, nil
		}
	}
	return 0, 0, errSizeNotReported
}

// setDisks makes the VM's disks as large as reserved and deletes them with it,
// so that a deleted VM leaves nothing behind that its quota no longer counts.
func setDisks(profile *armcompute.StorageProfile, disks imageDisks) {
	profile.OSDisk.DiskSizeGB = to.Ptr(disks.osGB)
	profile.OSDisk.DeleteOption = to.Ptr(armcompute.DiskDeleteOptionTypesDelete)
	for lun, size := range disks.dataGB {
		profile.DataDisks = append(profile.DataDisks, &armcompute.DataDisk{
			Lun:          to.Ptr(lun),
			CreateOption: to.Ptr(armcompute.DiskCreateOptionTypesFromImage),
			DiskSizeGB:   to.Ptr(size),
			DeleteOption: to.Ptr(armcompute.DiskDeleteOptionTypesDelete),
		})
	}
}

// createFailed settles the quota of a create Azure answered with err, and
// returns the error for the caller.
func (o *AzureOrchestrator) createFailed(ctx context.Context, hold *computequota.Hold, name string, err error) error {
	failure := &APIError{Op: "CreateVM", Err: err}
	if !errors.As(err, new(*rejectedError)) {
		o.undoCreate(ctx, hold, name)
		return failure
	}
	if !isPreconditionFailed(err) {
		hold.GiveBack(ctx)
		return failure
	}
	// The name is taken. When the client repeated a request whose answer was
	// lost, it is taken by the VM of this create.
	if hold != nil {
		ours, lookupErr := o.holdsQuota(context.WithoutCancel(ctx), name, hold.Ref())
		switch {
		case lookupErr != nil:
			hold.End(ctx, false)
		case ours:
			o.undoCreate(ctx, hold, name)
			return failure
		default:
			hold.GiveBack(ctx)
		}
	}
	return &SentinelCauseError{Sentinel: compute.ErrInstanceAlreadyExists, Cause: failure}
}

// undoCreate settles the quota of a create with an unclear outcome: it deletes
// the VM when there is one.
func (o *AzureOrchestrator) undoCreate(ctx context.Context, hold *computequota.Hold, name string) {
	hold.Undo(ctx, func(ctx context.Context) (bool, error) {
		azVM, err := o.describeVM(ctx, name)
		if err != nil || tagValue(azVM.Tags, quotaTagKey) != hold.Ref() {
			return false, err
		}
		return o.removeGeneration(ctx, name, generationOf(azVM))
	})
}
