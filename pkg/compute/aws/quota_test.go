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
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/internal/quotatest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

const quotaInstanceID = "i-1"

var (
	errUnreachable = errors.New("no answer")
	quotaProfile   = &entities.DeviceProfile{Name: "node"}
)

// refusal is EC2's answer to a request it does not accept.
func refusal() error {
	return &smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &http.Response{StatusCode: http.StatusBadRequest}},
		Err:      errors.New("refused"),
	}
}

// quotaCloud is an EC2 with room for one instance. Like EC2 it keeps a
// terminated instance and its tags, and an instance shuts down before it is
// terminated: it is shown shuttingDown times in that state.
type quotaCloud struct {
	*fakeEC2
	mu           sync.Mutex
	instance     *ec2types.Instance
	launches     int
	shuttingDown int
	runErr       error // answered instead of launching
	lostAnswer   error // answered after launching
	terminateErr error
	describeErr  error
}

func newQuotaCloud() *quotaCloud {
	c := &quotaCloud{fakeEC2: &fakeEC2{}, shuttingDown: 2}
	c.instanceTypes = func(_ context.Context, in *ec2.DescribeInstanceTypesInput) (*ec2.DescribeInstanceTypesOutput, error) {
		return &ec2.DescribeInstanceTypesOutput{InstanceTypes: []ec2types.InstanceTypeInfo{{
			InstanceType: in.InstanceTypes[0],
			VCpuInfo:     &ec2types.VCpuInfo{DefaultVCpus: awssdk.Int32(2)},
			MemoryInfo:   &ec2types.MemoryInfo{SizeInMiB: awssdk.Int64(8192)},
		}}}, nil
	}
	c.describeImages = func(context.Context, *ec2.DescribeImagesInput) (*ec2.DescribeImagesOutput, error) {
		out := nitroTPMImages()
		out.Images[0].BlockDeviceMappings = []ec2types.BlockDeviceMapping{
			{DeviceName: awssdk.String(rootDevice), Ebs: &ec2types.EbsBlockDevice{VolumeSize: awssdk.Int32(8)}},
			{DeviceName: awssdk.String("/dev/sdb"), Ebs: &ec2types.EbsBlockDevice{VolumeSize: awssdk.Int32(20)}},
			{DeviceName: awssdk.String("/dev/sdc"), VirtualName: awssdk.String("ephemeral0")},
		}
		return out, nil
	}
	c.runInstances = func(_ context.Context, in *ec2.RunInstancesInput) (*ec2.RunInstancesOutput, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.launches++
		if c.runErr != nil {
			return nil, c.runErr
		}
		instance := runningInstance(quotaInstanceID)
		instance.Tags = in.TagSpecifications[0].Tags
		c.instance = &instance
		if c.lostAnswer != nil {
			return nil, c.lostAnswer
		}
		return &ec2.RunInstancesOutput{Instances: []ec2types.Instance{instance}}, nil
	}
	c.describeInstances = func(ctx context.Context, in *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if err := errors.Join(ctx.Err(), c.describeErr); err != nil {
			return nil, err
		}
		if c.instance == nil {
			return describeOutput(), nil
		}
		for _, filter := range in.Filters {
			if tagValue(c.instance.Tags, quotaTagKey) != filter.Values[0] {
				return describeOutput(), nil
			}
		}
		if c.state() == ec2types.InstanceStateNameShuttingDown {
			if c.shuttingDown == 0 {
				c.setState(ec2types.InstanceStateNameTerminated)
			}
			c.shuttingDown--
		}
		return describeOutput(*c.instance), nil
	}
	c.terminateInstances = func(context.Context, *ec2.TerminateInstancesInput) (*ec2.TerminateInstancesOutput, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.terminateErr != nil {
			return nil, c.terminateErr
		}
		if c.instance == nil {
			return nil, notFoundErr{}
		}
		if c.state() != ec2types.InstanceStateNameTerminated {
			c.setState(ec2types.InstanceStateNameShuttingDown)
		}
		return &ec2.TerminateInstancesOutput{}, nil
	}
	return c
}

func (c *quotaCloud) state() ec2types.InstanceStateName { return c.instance.State.Name }

func (c *quotaCloud) setState(name ec2types.InstanceStateName) {
	c.instance.State = &ec2types.InstanceState{Name: name}
}

func newQuotaOrchestrator(t *testing.T, cloud *quotaCloud) (*AWSOrchestrator, *quotatest.Store) {
	t.Helper()
	store, guard := quotatest.New(t, map[quota.ResourceType]int64{
		quota.ResourceVMs: 1, quota.ResourceVCPUs: 4, quota.ResourceMemory: 16384, quota.ResourceDisk: 100,
	})
	o := newTestOrchestrator(t, cloud)
	o.aws.RootVolumeSizeGiB = 30
	require.True(t, computequota.Install(o, guard))
	return o, store
}

// restart is another daemon, or the same one after a restart: it knows the
// instances and the quota only from the cloud and the store.
func restart(t *testing.T, cloud *quotaCloud, store *quotatest.Store) *AWSOrchestrator {
	t.Helper()
	o := newTestOrchestrator(t, cloud)
	o.aws.RootVolumeSizeGiB = 30
	require.True(t, computequota.Install(o, store.Guard(t, quotatest.Caller)))
	return o
}

func requireAll(t *testing.T, store *quotatest.Store, vms, cpus, memoryMB, diskGB int64) {
	t.Helper()
	store.RequireTaken(t, quota.ResourceVMs, vms)
	store.RequireTaken(t, quota.ResourceVCPUs, cpus)
	store.RequireTaken(t, quota.ResourceMemory, memoryMB)
	store.RequireTaken(t, quota.ResourceDisk, diskGB)
}

func TestCreate_AtTheLimitRefused(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud)
	_, err := o.Create(context.Background(), quotaProfile)
	require.NoError(t, err)
	// The instance type's size, the configured root volume and the AMI's
	// second one.
	requireAll(t, store, 1, 2, 8192, 50)

	_, err = o.Create(context.Background(), quotaProfile)
	require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
	assert.Equal(t, 1, cloud.launches, "a refused instance is not launched")
}

func TestCreate_TakesTheImagesDisk(t *testing.T) {
	o, store := newQuotaOrchestrator(t, newQuotaCloud())
	o.aws.RootVolumeSizeGiB = 0
	_, err := o.Create(context.Background(), quotaProfile)
	require.NoError(t, err)
	store.RequireTaken(t, quota.ResourceDisk, 28)
}

func TestCreate_UnknownSizeRefused(t *testing.T) {
	for name, forget := range map[string]func(c *quotaCloud){
		"instance type": func(c *quotaCloud) { c.instanceTypes = nil },
		"instance type unanswered": func(c *quotaCloud) {
			c.instanceTypes = func(context.Context, *ec2.DescribeInstanceTypesInput) (*ec2.DescribeInstanceTypesOutput, error) {
				return nil, errUnreachable
			}
		},
		"image without volumes": func(c *quotaCloud) {
			c.describeImages = func(context.Context, *ec2.DescribeImagesInput) (*ec2.DescribeImagesOutput, error) {
				return nitroTPMImages(), nil
			}
		},
		"volume without a size": func(c *quotaCloud) {
			c.describeImages = func(context.Context, *ec2.DescribeImagesInput) (*ec2.DescribeImagesOutput, error) {
				out := nitroTPMImages()
				out.Images[0].BlockDeviceMappings = []ec2types.BlockDeviceMapping{{DeviceName: awssdk.String("/dev/sdb"), Ebs: &ec2types.EbsBlockDevice{}}}
				return out, nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cloud := newQuotaCloud()
			forget(cloud)
			o, store := newQuotaOrchestrator(t, cloud)
			o.aws.RootVolumeSizeGiB = 0
			_, err := o.Create(context.Background(), quotaProfile)
			require.ErrorAs(t, err, new(computequota.ErrAmountUnknown))
			assert.Zero(t, cloud.launches)
			requireAll(t, store, 0, 0, 0, 0)
		})
	}
}

func TestCreate_FailureGivesBack(t *testing.T) {
	t.Run("the cloud refuses", func(t *testing.T) {
		cloud := newQuotaCloud()
		cloud.runErr = refusal()
		o, store := newQuotaOrchestrator(t, cloud)
		_, err := o.Create(context.Background(), quotaProfile)
		require.ErrorIs(t, err, cloud.runErr)
		requireAll(t, store, 0, 0, 0, 0)
	})
	t.Run("the store does not take the commit", func(t *testing.T) {
		cloud := newQuotaCloud()
		o, store := newQuotaOrchestrator(t, cloud)
		store.RefuseUsage = errUnreachable
		_, err := o.Create(context.Background(), quotaProfile)
		require.ErrorIs(t, err, errUnreachable)
		assert.Equal(t, ec2types.InstanceStateNameTerminated, cloud.state())
		requireAll(t, store, 0, 0, 0, 0)
	})
	t.Run("the instance of a lost answer is terminated", func(t *testing.T) {
		cloud := newQuotaCloud()
		cloud.lostAnswer = errUnreachable
		o, store := newQuotaOrchestrator(t, cloud)
		ctx, cancel := context.WithCancel(context.Background())
		run := cloud.runInstances
		cloud.runInstances = func(ctx context.Context, in *ec2.RunInstancesInput) (*ec2.RunInstancesOutput, error) {
			defer cancel()
			return run(ctx, in)
		}
		_, err := o.Create(ctx, quotaProfile)
		require.ErrorIs(t, err, errUnreachable)
		assert.Equal(t, ec2types.InstanceStateNameTerminated, cloud.state())
		requireAll(t, store, 0, 0, 0, 0)
	})
}

// The quota stays taken while EC2 may still have the instance.
func TestCreate_FailureKeepsWhatMayExist(t *testing.T) {
	for name, fail := range map[string]func(c *quotaCloud, s *quotatest.Store){
		"no answer and no instance yet": func(c *quotaCloud, _ *quotatest.Store) { c.runErr = errUnreachable },
		"no answer and no lookup":       func(c *quotaCloud, _ *quotatest.Store) { c.lostAnswer, c.describeErr = errUnreachable, errUnreachable },
		"the instance is not terminated": func(c *quotaCloud, s *quotatest.Store) {
			s.RefuseUsage, c.terminateErr = errUnreachable, errUnreachable
		},
	} {
		t.Run(name, func(t *testing.T) {
			cloud := newQuotaCloud()
			o, store := newQuotaOrchestrator(t, cloud)
			fail(cloud, store)
			_, err := o.Create(context.Background(), quotaProfile)
			require.ErrorIs(t, err, errUnreachable)
			store.RequireHeld(t, quota.ResourceVMs, 1)
			launches := cloud.launches

			cloud.runErr, cloud.lostAnswer, cloud.describeErr, cloud.terminateErr, store.RefuseUsage = nil, nil, nil, nil, nil
			_, err = o.Create(context.Background(), quotaProfile)
			require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
			assert.Equal(t, launches, cloud.launches)

			// Once EC2 is known not to have it, it is returned.
			if cloud.instance != nil {
				cloud.setState(ec2types.InstanceStateNameTerminated)
			}
			store.Expire(t)
			_, err = o.Create(context.Background(), quotaProfile)
			require.NoError(t, err)
			requireAll(t, store, 1, 2, 8192, 50)
		})
	}
}

// A daemon that uses another account, endpoint or region does not see the
// instance, and does not take that for an instance that is gone.
func TestReconcile_AnotherAccountsInstancesStayTaken(t *testing.T) {
	for name, move := range map[string]func(o *AWSOrchestrator){
		"account": func(o *AWSOrchestrator) {
			o.account = func(context.Context) (string, error) { return "210987654321", nil }
		},
		"endpoint": func(o *AWSOrchestrator) { o.aws.Endpoint = "https://ec2.example.test" },
		"region":   func(o *AWSOrchestrator) { o.aws.Region = "eu-test-1" },
	} {
		t.Run(name, func(t *testing.T) {
			o, store := newQuotaOrchestrator(t, newQuotaCloud())
			_, err := o.Create(context.Background(), quotaProfile)
			require.NoError(t, err)
			store.Expire(t)

			elsewhere := newQuotaCloud()
			other := restart(t, elsewhere, store)
			move(other)
			_, err = other.Create(context.Background(), quotaProfile)
			require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
			assert.Zero(t, elsewhere.launches)
			store.RequireTaken(t, quota.ResourceVMs, 1)
		})
	}
	t.Run("not known", func(t *testing.T) {
		cloud := newQuotaCloud()
		o, _ := newQuotaOrchestrator(t, cloud)
		o.account = func(context.Context) (string, error) { return "", errUnreachable }
		_, err := o.Create(context.Background(), quotaProfile)
		require.ErrorIs(t, err, errUnreachable)
		assert.Zero(t, cloud.launches)
	})
}

// The scope has the endpoint the client uses, wherever the SDK read it, and
// the account is asked for there.
func TestScopeOfQuota_EndpointInEffect(t *testing.T) {
	emulator := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	}))
	t.Cleanup(emulator.Close)
	const elsewhere = "http://127.0.0.1:1"

	for name, tc := range map[string]struct {
		env            map[string]string
		configured, in string
	}{
		"environment, for EC2":          {env: map[string]string{"AWS_ENDPOINT_URL_EC2": emulator.URL}, in: emulator.URL},
		"environment, for all services": {env: map[string]string{"AWS_ENDPOINT_URL": emulator.URL}, in: emulator.URL},
		"environment, one for each": {
			env: map[string]string{"AWS_ENDPOINT_URL_EC2": elsewhere, "AWS_ENDPOINT_URL_STS": emulator.URL}, in: elsewhere,
		},
		"platform configuration first": {
			env: map[string]string{"AWS_ENDPOINT_URL_EC2": elsewhere}, configured: emulator.URL, in: emulator.URL,
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
			t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
			for _, variable := range []string{"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_EC2", "AWS_ENDPOINT_URL_STS", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"} {
				t.Setenv(variable, tc.env[variable])
			}
			created, err := New(context.Background(), &compute.OrchestratorConfig{Provider: compute.ProviderAWS, AWS: &compute.AWSProviderConfig{
				Region: "eu-west-1", AMIID: "ami-1", InstanceType: "m5.large",
				AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret", Endpoint: tc.configured,
			}}, nil)
			require.NoError(t, err)
			scope, err := created.(*AWSOrchestrator).scopeOfQuota(context.Background())
			require.NoError(t, err)
			assert.Equal(t, "aws:123456789012:"+url.QueryEscape(tc.in)+":eu-west-1", scope)
		})
	}
}

// Every volume of the AMI is as large as reserved and ends with the instance,
// and the request ends before another node may decide the quota.
func TestCreate_VolumesAreTheReservedOnes(t *testing.T) {
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud)
	launch, bounded := cloud.runInstances, false
	sizes := map[string]int32{}
	cloud.runInstances = func(ctx context.Context, in *ec2.RunInstancesInput) (*ec2.RunInstancesOutput, error) {
		_, bounded = ctx.Deadline()
		for _, mapping := range in.BlockDeviceMappings {
			sizes[awssdk.ToString(mapping.DeviceName)] = awssdk.ToInt32(mapping.Ebs.VolumeSize)
			assert.True(t, awssdk.ToBool(mapping.Ebs.DeleteOnTermination), awssdk.ToString(mapping.DeviceName))
		}
		return launch(ctx, in)
	}
	_, err := o.Create(context.Background(), quotaProfile)
	require.NoError(t, err)
	assert.Equal(t, map[string]int32{rootDevice: 30, "/dev/sdb": 20}, sizes)
	store.RequireTaken(t, quota.ResourceDisk, 50)
	assert.True(t, bounded)
}

func TestDelete_FreesOnce(t *testing.T) {
	ctx := context.Background()
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud)
	created, err := o.Create(ctx, quotaProfile)
	require.NoError(t, err)
	restarted := restart(t, cloud, store)

	cloud.terminateErr = errUnreachable
	require.Error(t, restarted.Delete(ctx, created.ID))
	requireAll(t, store, 1, 2, 8192, 50)

	cloud.terminateErr = nil
	require.NoError(t, restarted.Delete(ctx, created.ID))
	assert.Equal(t, ec2types.InstanceStateNameTerminated, cloud.state())
	requireAll(t, store, 0, 0, 0, 0)

	// The next instance's amount is not freed by a repeated delete.
	hold, err := o.quotaGuard.Reserve(ctx, computequota.KindVM, "next", 0, 0, 0)
	require.NoError(t, err)
	require.NoError(t, hold.Commit(ctx))
	require.NoError(t, restarted.Delete(ctx, created.ID))
	store.RequireTaken(t, quota.ResourceVMs, 1)

	cloud.instance = nil
	require.ErrorIs(t, restarted.Delete(ctx, created.ID), compute.ErrInstanceNotFound)
}

func TestDelete_ConcurrentFreeOnce(t *testing.T) {
	ctx := context.Background()
	cloud := newQuotaCloud()
	o, store := newQuotaOrchestrator(t, cloud)
	created, err := o.Create(ctx, quotaProfile)
	require.NoError(t, err)

	deleters := []*AWSOrchestrator{o, o, restart(t, cloud, store), restart(t, cloud, store)}
	errs := make([]error, len(deleters))
	var wg sync.WaitGroup
	for i, deleter := range deleters {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = deleter.Delete(ctx, created.ID)
		}()
	}
	wg.Wait()
	require.NoError(t, errors.Join(errs...))
	requireAll(t, store, 0, 0, 0, 0)
}

// An instance that shuts down still counts.
func TestDelete_ShuttingDownStaysTaken(t *testing.T) {
	ctx := context.Background()
	cloud := newQuotaCloud()
	cloud.shuttingDown = 1 << 30
	o, store := newQuotaOrchestrator(t, cloud)
	created, err := o.Create(ctx, quotaProfile)
	require.NoError(t, err)

	o.pollTimeout = 20 * time.Millisecond
	require.NoError(t, o.Delete(ctx, created.ID))
	assert.Equal(t, ec2types.InstanceStateNameShuttingDown, cloud.state())
	requireAll(t, store, 1, 2, 8192, 50)
	store.Expire(t)
	_, err = o.Create(ctx, quotaProfile)
	require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))

	cloud.mu.Lock()
	cloud.shuttingDown = 0
	cloud.mu.Unlock()
	_, err = o.Get(ctx, created.ID)
	require.NoError(t, err)
	_, err = o.Create(ctx, quotaProfile)
	require.NoError(t, err)
	requireAll(t, store, 1, 2, 8192, 50)
}
