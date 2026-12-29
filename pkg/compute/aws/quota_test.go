//go:build awscompute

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
	"errors"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/internal/quotatest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

const quotaInstanceID = "i-1"

// quotaCloud is an EC2 with room for one instance. Like EC2 it keeps a
// terminated instance and its tags.
type quotaCloud struct {
	*fakeEC2
	instance     *ec2types.Instance
	launches     int
	runErr       error
	terminateErr error
}

func newQuotaCloud() *quotaCloud {
	c := &quotaCloud{fakeEC2: &fakeEC2{}}
	c.runInstances = func(_ context.Context, in *ec2.RunInstancesInput) (*ec2.RunInstancesOutput, error) {
		c.launches++
		if c.runErr != nil {
			return nil, c.runErr
		}
		instance := runningInstance(quotaInstanceID)
		instance.Tags = in.TagSpecifications[0].Tags
		c.instance = &instance
		return &ec2.RunInstancesOutput{Instances: []ec2types.Instance{instance}}, nil
	}
	c.describeInstances = func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{*c.instance}}}}, nil
	}
	c.terminateInstances = func(context.Context, *ec2.TerminateInstancesInput) (*ec2.TerminateInstancesOutput, error) {
		if c.terminateErr != nil {
			return nil, c.terminateErr
		}
		previous := c.instance.State
		c.instance.State = &ec2types.InstanceState{Name: ec2types.InstanceStateNameTerminated}
		return &ec2.TerminateInstancesOutput{TerminatingInstances: []ec2types.InstanceStateChange{{
			InstanceId: awssdk.String(quotaInstanceID), PreviousState: previous, CurrentState: c.instance.State,
		}}}, nil
	}
	return c
}

func newQuotaOrchestrator(t *testing.T, cloud *quotaCloud) (*AWSOrchestrator, *quotatest.Store) {
	t.Helper()
	store, guard := quotatest.New(t, map[quota.ResourceType]int64{quota.ResourceVMs: 1, quota.ResourceDisk: 100})
	o := newTestOrchestrator(t, cloud)
	o.aws.SkipNitroTPMAssertion = true
	o.aws.RootVolumeSizeGiB = 30
	o.SetQuotaGuard(guard)
	return o, store
}

func TestCreate_AtTheLimitRefused(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud)
	profile := &entities.DeviceProfile{Name: "node"}
	_, err := o.Create(context.Background(), profile)
	require.NoError(t, err)
	store.RequireTaken(t, quota.ResourceVMs, 1)
	store.RequireTaken(t, quota.ResourceDisk, 30)

	_, err = o.Create(context.Background(), profile)
	require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
	assert.Equal(t, 1, cloud.launches, "a refused instance is not launched")
}

func TestCreate_FailureGivesBack(t *testing.T) {
	refused := errors.New("refused")

	t.Run("the cloud refuses", func(t *testing.T) {
		cloud := newQuotaCloud()
		cloud.runErr = refused
		o, store := newQuotaOrchestrator(t, cloud)
		_, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "node"})
		require.ErrorIs(t, err, refused)
		store.RequireTaken(t, quota.ResourceVMs, 0)
	})
	t.Run("the store does not take the commit", func(t *testing.T) {
		cloud := newQuotaCloud()
		o, store := newQuotaOrchestrator(t, cloud)
		store.RefuseUsage = refused
		_, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "node"})
		require.ErrorIs(t, err, refused)
		assert.Equal(t, ec2types.InstanceStateNameTerminated, cloud.instance.State.Name)
		store.RequireTaken(t, quota.ResourceVMs, 0)
	})
}

func TestDelete_FreesOnce(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud)
	created, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "node"})
	require.NoError(t, err)

	// Another orchestrator knows the instance only from the cloud, as after a
	// restart.
	restarted := newTestOrchestrator(t, cloud)
	restarted.SetQuotaGuard(o.quotaGuard)

	cloud.terminateErr = errors.New("busy")
	require.Error(t, restarted.Delete(context.Background(), created.ID))
	store.RequireTaken(t, quota.ResourceVMs, 1)

	cloud.terminateErr = nil
	require.NoError(t, restarted.Delete(context.Background(), created.ID))
	store.RequireTaken(t, quota.ResourceVMs, 0)
	store.RequireTaken(t, quota.ResourceDisk, 0)

	// The next instance's amount is not freed by a repeated delete.
	hold, err := o.quotaGuard.Reserve(context.Background(), "vm", "next", 0, 0, 0)
	require.NoError(t, err)
	require.NoError(t, hold.Commit(context.Background()))
	require.NoError(t, restarted.Delete(context.Background(), created.ID))
	store.RequireTaken(t, quota.ResourceVMs, 1)
}
