//go:build gcpcompute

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

package gcp

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"

	computepb "cloud.google.com/go/compute/apiv1/computepb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
)

// scopeOfQuota names the zone the instances live in.
func (o *GCPOrchestrator) scopeOfQuota() string {
	return "gcp:" + o.gcp.ProjectID + "/" + o.gcp.Zone
}

// holdsQuota reports whether the instance exists and carries the quota
// reference.
func (o *GCPOrchestrator) holdsQuota(ctx context.Context, name, ref string) (bool, error) {
	inst, err := o.describeInstance(ctx, name)
	if errors.Is(err, compute.ErrInstanceNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return quotaRef(inst) == ref, nil
}

// quotaRef is the quota reference in the instance's description, or empty.
func quotaRef(inst *computepb.Instance) string {
	ref, ok := strings.CutPrefix(inst.GetDescription(), quotaDescriptionPrefix)
	if !ok {
		return ""
	}
	return ref
}

// reserveQuota reserves what an instance of the configured machine type and
// image takes from the quota of the caller's tenant, and returns the size (GB)
// of the boot disk it counted.
func (o *GCPOrchestrator) reserveQuota(ctx context.Context, name string) (*computequota.Hold, int64, error) {
	if o.quotaGuard == nil {
		return nil, 0, nil
	}
	machine, err := o.client.GetMachineType(ctx, resourceName(o.gcp.MachineType))
	if err == nil && (machine.GetGuestCpus() <= 0 || machine.GetMemoryMb() <= 0) {
		err = errSizeNotReported
	}
	if err != nil {
		return nil, 0, computequota.ErrAmountUnknown{What: "vCPUs and memory of machine type " + o.gcp.MachineType, Err: err}
	}
	project, family, image := o.sourceImage()
	source, err := o.client.GetImage(ctx, project, family, image)
	if err == nil && (source.GetDiskSizeGb() <= 0 || source.GetDiskSizeGb() > math.MaxInt32) {
		err = errSizeNotReported
	}
	if err != nil {
		return nil, 0, computequota.ErrAmountUnknown{What: "disk of image " + o.gcp.SourceImage, Err: err}
	}
	diskGB := source.GetDiskSizeGb()
	hold, err := o.quotaGuard.Reserve(ctx, computequota.KindVM, name, int(machine.GetGuestCpus()), int(machine.GetMemoryMb()), int(diskGB))
	return hold, diskGB, err
}

// sourceImage splits the configured image, a URL or a part of one, into its
// project and either the family or the name of the image.
func (o *GCPOrchestrator) sourceImage() (project, family, image string) {
	project = o.gcp.ProjectID
	parts := strings.Split(o.gcp.SourceImage, "/")
	if i := slices.Index(parts, "projects"); i >= 0 && i+1 < len(parts) {
		project = parts[i+1]
	}
	last := parts[len(parts)-1]
	if len(parts) > 1 && parts[len(parts)-2] == "family" {
		return project, last, ""
	}
	return project, "", last
}

// undoInsert settles the quota of an insert with an unclear outcome: it deletes
// the instance when there is one.
func (o *GCPOrchestrator) undoInsert(ctx context.Context, hold *computequota.Hold, name string) {
	hold.Undo(ctx, func(ctx context.Context) (bool, error) {
		err := o.client.DeleteInstance(ctx, name)
		return err == nil, err
	})
}
