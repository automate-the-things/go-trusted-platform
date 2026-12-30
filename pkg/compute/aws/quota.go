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
	"maps"
	"net/url"
	"slices"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
)

// rootDevice is the device whose size RootVolumeSizeGiB sets.
const rootDevice = "/dev/xvda"

// bindQuota makes every create reserve through guard.
func (o *AWSOrchestrator) bindQuota(guard *computequota.Guard) {
	guard.Bind(computequota.Resources{
		Scope: o.scopeOfQuota,
		Exists: func(ctx context.Context, _, ref string) (bool, error) {
			inst, err := o.instanceOfQuota(ctx, ref)
			return inst != nil, err
		},
	})
	o.quotaGuard = guard
}

// scopeOfQuota names the instances the client can see: those of its account at
// the endpoint in effect, in its region.
func (o *AWSOrchestrator) scopeOfQuota(ctx context.Context) (string, error) {
	if o.account == nil {
		return "", errAccountUnknown
	}
	account, err := o.account(ctx)
	if err != nil {
		return "", err
	}
	if account == "" {
		return "", errAccountUnknown
	}
	return strings.Join([]string{"aws", account, url.QueryEscape(o.endpoint()), o.aws.Region}, ":"), nil
}

// endpoint is where the client sends its requests when that is not the
// region's own endpoint. The SDK also reads it from its environment and its
// configuration file, so a client that knows it is asked.
func (o *AWSOrchestrator) endpoint() string {
	if client, ok := o.client.(interface{ Options() ec2.Options }); ok {
		return awssdk.ToString(client.Options().BaseEndpoint)
	}
	return o.aws.Endpoint
}

// accountOf returns the function that asks STS for the account of the
// credentials. An EC2 endpoint that is not one of AWS, as of an emulator,
// serves STS as well, unless the SDK is configured with one for STS.
func accountOf(cfg awssdk.Config, endpoint string) func(ctx context.Context) (string, error) {
	client := sts.NewFromConfig(cfg, func(o *sts.Options) {
		if o.BaseEndpoint == nil && endpoint != "" && !isAWSEndpoint(endpoint) {
			o.BaseEndpoint = awssdk.String(endpoint)
		}
	})
	return func(ctx context.Context) (string, error) {
		identity, err := client.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if err != nil {
			return "", &APIError{Op: "GetCallerIdentity", Err: err}
		}
		return awssdk.ToString(identity.Account), nil
	}
}

// isAWSEndpoint reports whether the endpoint is a host of AWS, which serves EC2
// only.
func isAWSEndpoint(endpoint string) bool {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	return strings.HasSuffix(host, ".amazonaws.com") || strings.HasSuffix(host, ".amazonaws.com.cn")
}

// reserveQuota reserves what an instance of the configured type and AMI takes
// from the quota of the caller's tenant, and returns the size (GB) of the EBS
// volumes it counted by their device.
func (o *AWSOrchestrator) reserveQuota(ctx context.Context, name string) (*computequota.Hold, map[string]int32, error) {
	if o.quotaGuard == nil {
		return nil, nil, nil
	}
	cpus, memoryMB, err := o.machineSize(ctx)
	if err != nil {
		return nil, nil, computequota.ErrAmountUnknown{What: "vCPUs and memory of instance type " + o.aws.InstanceType, Err: err}
	}
	volumes, err := o.volumeSizes(ctx)
	if err != nil {
		return nil, nil, computequota.ErrAmountUnknown{What: "disk of AMI " + o.aws.AMIID, Err: err}
	}
	diskGB := 0
	for _, size := range volumes {
		diskGB += int(size)
	}
	hold, err := o.quotaGuard.Reserve(ctx, computequota.KindVM, name, cpus, memoryMB, diskGB)
	return hold, volumes, err
}

// reservedVolumes makes the instance's volumes as large as reserved and deletes
// them with it, whatever the AMI says, so that a terminated instance leaves
// nothing behind that its quota no longer counts.
func reservedVolumes(volumes map[string]int32) []ec2types.BlockDeviceMapping {
	mappings := make([]ec2types.BlockDeviceMapping, 0, len(volumes))
	for _, device := range slices.Sorted(maps.Keys(volumes)) {
		mappings = append(mappings, ec2types.BlockDeviceMapping{
			DeviceName: awssdk.String(device),
			Ebs: &ec2types.EbsBlockDevice{
				VolumeSize:          awssdk.Int32(volumes[device]),
				DeleteOnTermination: awssdk.Bool(true),
			},
		})
	}
	return mappings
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

// volumeSizes are the sizes (GB) of all EBS volumes an instance of the
// configured AMI starts with, by device, with the configured root volume size in
// place of the AMI's.
func (o *AWSOrchestrator) volumeSizes(ctx context.Context) (map[string]int32, error) {
	image, err := o.describeImage(ctx)
	if err != nil {
		return nil, err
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
	for _, size := range volumes {
		if size <= 0 {
			return nil, errSizeNotReported
		}
	}
	if image == nil || len(volumes) == 0 {
		return nil, errSizeNotReported
	}
	return volumes, nil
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
