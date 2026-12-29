//go:build awscompute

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

package aws

import (
	"context"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
)

// rootDevice is the device whose size RootVolumeSizeGiB sets.
const rootDevice = "/dev/xvda"

// reserveQuota reserves what an instance of the configured type and AMI takes
// from the quota of the caller's tenant.
func (o *AWSOrchestrator) reserveQuota(ctx context.Context, name string) (*computequota.Hold, error) {
	if o.quotaGuard == nil {
		return nil, nil
	}
	cpus, memoryMB, err := o.machineSize(ctx)
	if err != nil {
		return nil, computequota.ErrAmountUnknown{What: "vCPUs and memory of instance type " + o.aws.InstanceType, Err: err}
	}
	diskGB, err := o.diskSize(ctx)
	if err != nil {
		return nil, computequota.ErrAmountUnknown{What: "disk of AMI " + o.aws.AMIID, Err: err}
	}
	return o.quotaGuard.Reserve(ctx, computequota.KindVM, name, cpus, memoryMB, diskGB)
}

// machineSize is the vCPUs and memory (MB) of the configured instance type.
func (o *AWSOrchestrator) machineSize(ctx context.Context) (cpus, memoryMB int, err error) {
	out, err := o.client.DescribeInstanceTypes(ctx, &ec2.DescribeInstanceTypesInput{
		InstanceTypes: []ec2types.InstanceType{ec2types.InstanceType(o.aws.InstanceType)},
	})
	if err != nil {
		return 0, 0, &APIError{Op: "DescribeInstanceTypes", Err: err}
	}
	for _, info := range out.InstanceTypes {
		if info.VCpuInfo != nil && info.MemoryInfo != nil {
			cpus, memoryMB = int(awssdk.ToInt32(info.VCpuInfo.DefaultVCpus)), int(awssdk.ToInt64(info.MemoryInfo.SizeInMiB))
		}
	}
	if cpus <= 0 || memoryMB <= 0 {
		return 0, 0, errSizeNotReported
	}
	return cpus, memoryMB, nil
}

// diskSize is the size (GB) of all EBS volumes an instance of the configured
// AMI starts with, with the configured root volume size in place of the AMI's.
func (o *AWSOrchestrator) diskSize(ctx context.Context) (int, error) {
	image, err := o.describeImage(ctx)
	if err != nil {
		return 0, err
	}
	volumes := map[string]int32{}
	if image != nil {
		for _, mapping := range image.BlockDeviceMappings {
			if mapping.Ebs != nil {
				volumes[awssdk.ToString(mapping.DeviceName)] = awssdk.ToInt32(mapping.Ebs.VolumeSize)
			}
		}
	}
	if o.aws.RootVolumeSizeGiB > 0 {
		volumes[rootDevice] = o.aws.RootVolumeSizeGiB
	}
	total := 0
	for _, size := range volumes {
		if size <= 0 {
			return 0, errSizeNotReported
		}
		total += int(size)
	}
	if image == nil || total == 0 {
		return 0, errSizeNotReported
	}
	return total, nil
}

// instanceOfQuota is the instance that carries the quota reference and is not
// terminated, or nil when there is none.
func (o *AWSOrchestrator) instanceOfQuota(ctx context.Context, ref string) (*ec2types.Instance, error) {
	out, err := o.client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{
		Filters: []ec2types.Filter{{Name: awssdk.String("tag:" + quotaTagKey), Values: []string{ref}}},
	})
	if err != nil {
		return nil, &APIError{Op: "DescribeInstances", Err: err}
	}
	for _, reservation := range out.Reservations {
		for _, inst := range reservation.Instances {
			if inst.State == nil || inst.State.Name != ec2types.InstanceStateNameTerminated {
				return &inst, nil
			}
		}
	}
	return nil, nil
}

// undoLaunch settles the quota of a launch EC2 gave no clear answer to: it
// terminates the instance when there is one.
func (o *AWSOrchestrator) undoLaunch(ctx context.Context, hold *computequota.Hold) {
	hold.Undo(ctx, func(ctx context.Context) (bool, error) {
		inst, err := o.instanceOfQuota(ctx, hold.Ref())
		if err != nil || inst == nil {
			return false, err
		}
		return o.terminate(ctx, awssdk.ToString(inst.InstanceId))
	})
}
